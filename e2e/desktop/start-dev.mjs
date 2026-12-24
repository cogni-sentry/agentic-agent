import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const desktopRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../desktop");
const viteEntry = path.join(desktopRoot, "node_modules", "vite", "bin", "vite.js");
const child = spawn(process.execPath, [viteEntry, "--host", "127.0.0.1", "--port", "1420"], {
  cwd: desktopRoot,
  env: {
    ...process.env,
    GUARD_TARGET: process.env.GUARD_TARGET || "http://127.0.0.1:18091",
  },
  stdio: "inherit",
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => child.kill(signal));
}

child.on("error", error => {
  console.error(`cannot start desktop development server: ${error.message}`);
  process.exit(1);
});
child.on("exit", code => process.exit(code ?? 1));
