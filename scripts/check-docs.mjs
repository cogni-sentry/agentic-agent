#!/usr/bin/env node

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const files = ["README.md", "desktop/README.md"];

function collect(relativeDirectory) {
  const directory = path.join(root, relativeDirectory);
  if (!existsSync(directory)) return;
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === "target" || entry.name.startsWith(".")) continue;
    const relative = path.join(relativeDirectory, entry.name);
    if (entry.isDirectory()) collect(relative);
    else if (entry.name.endsWith(".md") || entry.name.endsWith(".txt")) files.push(relative);
  }
}

collect("docs");
collect("e2e");
collect("packaging");

const errors = [];
let checkedLinks = 0;

for (const relativeFile of [...new Set(files)].sort()) {
  const absoluteFile = path.join(root, relativeFile);
  if (!existsSync(absoluteFile) || !statSync(absoluteFile).isFile()) {
    errors.push(`${relativeFile}: required documentation file is missing`);
    continue;
  }
  const lines = readFileSync(absoluteFile, "utf8").split(/\r?\n/);
  let inFence = false;
  lines.forEach((line, index) => {
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      return;
    }
    if (inFence) return;
    for (const match of line.matchAll(/\[[^\]]*\]\(([^)]+)\)/g)) {
      let target = match[1].trim();
      if (target.startsWith("<") && target.endsWith(">")) target = target.slice(1, -1);
      if (/^(?:https?:|mailto:|codex:|#)/i.test(target)) continue;
      target = target.split("#", 1)[0].split("?", 1)[0];
      if (!target) continue;
      checkedLinks += 1;
      let decoded = target;
      try {
        decoded = decodeURIComponent(target);
      } catch {
        errors.push(`${relativeFile}:${index + 1}: invalid URL encoding in ${target}`);
        continue;
      }
      const resolved = decoded.startsWith("/")
        ? path.join(root, decoded.slice(1))
        : path.resolve(path.dirname(absoluteFile), decoded);
      const insideRoot = resolved === root || resolved.startsWith(`${root}${path.sep}`);
      if (!insideRoot || !existsSync(resolved)) {
        errors.push(`${relativeFile}:${index + 1}: missing local link target ${target}`);
      }
    }
  });
  if (inFence) errors.push(`${relativeFile}: unclosed fenced code block`);
}

if (errors.length) {
  console.error("Documentation check failed:");
  for (const error of errors) console.error(`  ${error}`);
  process.exit(1);
}

console.log(`Documentation check passed: ${files.length} files, ${checkedLinks} local links`);
