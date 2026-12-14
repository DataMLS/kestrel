import { mkdir, readlink, symlink } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const launcher = fileURLToPath(new URL("./kestrel.mjs", import.meta.url));
const binDir = path.join(homedir(), ".local", "bin");
const command = path.join(binDir, "kestrel");

try {
  await mkdir(binDir, { recursive: true });
  try {
    await symlink(launcher, command);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;

    const target = await readlink(command).catch((readError) => {
      if (readError.code === "EINVAL") return null;
      throw readError;
    });
    if (target === null || path.resolve(binDir, target) !== launcher) {
      throw new Error(`${command} already exists. Move it before installing this checkout.`);
    }
  }
  console.log(`Kestrel is available at ${command}`);
} catch (error) {
  console.error(`[kestrel] ${error.message}`);
  process.exitCode = 1;
}
