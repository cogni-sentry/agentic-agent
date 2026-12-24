import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const desktop = path.join(root, "desktop");
const packageJSON = JSON.parse(await readFile(path.join(desktop, "package.json"), "utf8"));
const packageLock = JSON.parse(await readFile(path.join(desktop, "package-lock.json"), "utf8"));
const tauriConfig = JSON.parse(
  await readFile(path.join(desktop, "src-tauri", "tauri.conf.json"), "utf8"),
);
const cargoToml = await readFile(path.join(desktop, "src-tauri", "Cargo.toml"), "utf8");
const cargoVersion = cargoToml.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
const packagingVersion = (
  await readFile(path.join(root, "packaging", "macos", "VERSION"), "utf8")
).trim();

const versions = {
  "package.json": packageJSON.version,
  "package-lock.json": packageLock.packages?.[""]?.version,
  "tauri.conf.json": tauriConfig.version,
  "Cargo.toml": cargoVersion,
  "packaging/macos/VERSION": packagingVersion,
};
const expected = packageJSON.version;
const mismatched = Object.entries(versions).filter(([, version]) => version !== expected);

if (!expected || mismatched.length > 0) {
  const detail = Object.entries(versions)
    .map(([file, version]) => `${file}=${version ?? "<missing>"}`)
    .join(", ");
  console.error(`Desktop version metadata is inconsistent: ${detail}`);
  process.exit(1);
}

console.log(`Desktop version metadata: ${expected}`);
