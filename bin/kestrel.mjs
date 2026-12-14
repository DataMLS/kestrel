#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const harnessRoot = path.resolve(__dirname, "..");

function resolvePiEntry() {
  try {
    const req = createRequire(import.meta.url);
    const pkgPath = req.resolve("@earendil-works/pi-coding-agent/package.json");
    const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    const binRel = typeof pkg.bin === "string" ? pkg.bin : pkg.bin?.pi;
    if (binRel) {
      const cliPath = path.resolve(path.dirname(pkgPath), binRel);
      if (fs.existsSync(cliPath)) {
        return { cmd: process.execPath, prefixArgs: [cliPath] };
      }
    }
  } catch {
    // Fall back to local .bin/pi below
  }
  const localBin = path.join(harnessRoot, "node_modules", ".bin", "pi");
  if (fs.existsSync(localBin)) {
    return { cmd: localBin, prefixArgs: [] };
  }
  return null;
}

const piEntry = resolvePiEntry();
if (!piEntry) {
  console.error(
    `[kestrel] Pi CLI (@earendil-works/pi-coding-agent) not found. Run 'npm install' inside ${harnessRoot} first.`
  );
  process.exit(1);
}

// Isolated agent dir so Kestrel's skills & optional local providers don't
// collide with the user's personal ~/.pi/agent configuration.
const configuredAgentDir = process.env.KESTREL_AGENT_DIR || process.env.BASELINE_AGENT_DIR;
const agentDir =
  configuredAgentDir ||
  path.join(os.tmpdir(), `kestrel-pi-agent-${process.pid}`);
fs.mkdirSync(agentDir, { recursive: true });

const apiKey = process.env.KESTREL_API_KEY || process.env.BASELINE_API_KEY || "EMPTY";

// Materialize local/self-hosted provider definitions (used when --model baseline-* or KESTREL_BASE_URL/BASELINE_BASE_URL is set)
const templatePath = path.join(harnessRoot, "config", "models.json");
const modelsCfg = JSON.parse(fs.readFileSync(templatePath, "utf8"));
const baseUrlOverride = process.env.KESTREL_BASE_URL || process.env.BASELINE_BASE_URL;
if (baseUrlOverride) {
  for (const provider of Object.values(modelsCfg.providers || {})) {
    provider.baseUrl = baseUrlOverride;
  }
}

async function discoverLiveModel(baseUrl, key) {
  try {
    const headers = key && key !== "EMPTY" ? { Authorization: `Bearer ${key}` } : {};
    const res = await fetch(`${baseUrl.replace(/\/+$/, "")}/models`, {
      headers,
      signal: AbortSignal.timeout(2000),
    });
    if (!res.ok) return null;
    const body = await res.json();
    const list = Array.isArray(body?.data) ? body.data : [];
    const base = list.find((m) => m && m.id && !m.parent) || list.find((m) => m && m.id);
    if (!base) return null;
    return {
      id: base.id,
      contextWindow:
        typeof base.max_model_len === "number" && base.max_model_len > 0
          ? base.max_model_len
          : undefined,
    };
  } catch {
    return null;
  }
}

const rawArgs = process.argv.slice(2);
const hasModelFlag = rawArgs.some(
  (a) => a === "--model" || a === "-m" || a === "--list-models" || a === "--help" || a === "-h"
);
const isHelpFlag = rawArgs.some((a) => a === "--help" || a === "-h");

// Cloud-first default: if the user has a cloud API key and didn't specify KESTREL_BASE_URL/KESTREL_MODEL (or BASELINE_*),
// let Pi use their cloud provider directly (zero GPU required).
const hasCloudKey = Boolean(
  process.env.ANTHROPIC_API_KEY ||
    process.env.OPENAI_API_KEY ||
    process.env.GEMINI_API_KEY ||
    process.env.OPENROUTER_API_KEY
);

const modelOverride = process.env.KESTREL_MODEL || process.env.BASELINE_MODEL;
const shouldProbeLocal =
  !isHelpFlag &&
  (Boolean(baseUrlOverride) ||
    !hasCloudKey ||
    (modelOverride && modelOverride.startsWith("baseline-")) ||
    rawArgs.some((a) => a.startsWith("baseline-")) ||
    rawArgs.includes("--list-models"));

let defaultCraModelId =
  modelsCfg.providers?.["baseline-cra"]?.models?.[0]?.id || "Qwen/Qwen3.8-27B";

if (shouldProbeLocal) {
  const probeUrl =
    baseUrlOverride ||
    modelsCfg.providers?.["baseline-cra"]?.baseUrl ||
    "http://127.0.0.1:8000/v1";
  const live = await discoverLiveModel(probeUrl, apiKey);
  if (live) {
    defaultCraModelId = live.id;
    const shortName = live.id.includes("/") ? live.id.split("/").pop() : live.id;
    for (const [provKey, label] of [
      ["baseline-cra", "CRA"],
      ["baseline-stock", "Stock"],
    ]) {
      const prov = modelsCfg.providers?.[provKey];
      if (!prov || !Array.isArray(prov.models)) continue;
      const existing = prov.models.find((m) => m.id === live.id);
      if (existing) {
        if (live.contextWindow) existing.contextWindow = live.contextWindow;
      } else {
        const tmpl = prov.models[0] || {
          reasoning: false,
          input: ["text"],
          contextWindow: 32768,
          maxTokens: 16384,
          cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
          samplingParams: { temperature: 0.7, top_p: 0.95 },
        };
        prov.models.unshift({
          ...tmpl,
          id: live.id,
          name: `${shortName} (${label})`,
          contextWindow: live.contextWindow ?? tmpl.contextWindow,
        });
      }
    }
  }
}

fs.writeFileSync(
  path.join(agentDir, "models.json"),
  JSON.stringify(modelsCfg, null, 2)
);

// Link general-purpose security skills so Pi auto-discovers them
const skillsSrc = path.join(harnessRoot, "skills");
const skillsDst = path.join(agentDir, "skills");
if (!fs.existsSync(skillsDst)) {
  fs.symlinkSync(skillsSrc, skillsDst, "dir");
}

let piArgs = rawArgs;
if (!hasModelFlag) {
  if (modelOverride) {
    piArgs = ["--model", modelOverride, ...rawArgs];
  } else if (baseUrlOverride) {
    piArgs = ["--model", `baseline-cra/${defaultCraModelId}`, ...rawArgs];
  } else if (!hasCloudKey) {
    piArgs = ["--model", `baseline-cra/${defaultCraModelId}`, ...rawArgs];
  }
}

const child = spawn(piEntry.cmd, [...piEntry.prefixArgs, ...piArgs], {
  stdio: "inherit",
  env: {
    ...process.env,
    PI_CODING_AGENT_DIR: agentDir,
    KESTREL_API_KEY: apiKey,
    BASELINE_API_KEY: apiKey,
  },
});

child.on("exit", (code, signal) => {
  if (!configuredAgentDir) {
    try {
      fs.rmSync(agentDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  }
  if (signal) {
    process.kill(process.pid, signal);
  }
  process.exit(code ?? 0);
});
