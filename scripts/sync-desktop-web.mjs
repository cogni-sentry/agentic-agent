import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = path.join(root, "desktop", "dist");
const destination = path.join(root, "internal", "ui", "desktopweb");

const index = await fs.readFile(path.join(source, "index.html"), "utf8");
if (!index.includes("__UI_TOKEN__")) {
  throw new Error("Desktop index.html has no Guard token placeholder");
}
if (!index.includes("/assets/")) {
  throw new Error("Desktop build has no hashed web assets");
}

await fs.rm(destination, { recursive: true, force: true });
await fs.mkdir(destination, { recursive: true });
await fs.cp(source, destination, { recursive: true });

const files = await fs.readdir(path.join(destination, "assets"));
if (!files.some(file => file.endsWith(".js")) || !files.some(file => file.endsWith(".css"))) {
  throw new Error("Desktop build is missing JavaScript or CSS assets");
}
console.log(`Guard Web UI synced from Desktop build (${files.length} assets)`);
