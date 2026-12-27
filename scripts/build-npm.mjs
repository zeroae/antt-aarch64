#!/usr/bin/env node
// Stages a publishable npm package for @zeroae/antt-aarch64 in dist/npm/.
//
// The package ships the two libraries declared under `package.json#antt.libraries`:
//   - AArch64 (`aarch64/`)
//   - AArch64User (`aarch64-user/`)
// keeping `aarch64-demo/`, `tools/`, `negative-control/`, `docs/`, `scripts/`, `.antt/`, and any
// cached Arm `ISA_A64_xml` files out of the staged package and published tarballs.
//
// In git (standalone dev), each `antt-project.json` mounts `.antt/lib` so `./check.sh` and
// `npx @zeroae/antt check` work on a fresh clone with zero `npm install`.
// In the staged npm package, `.antt/lib` and `.antt/lib/*` mounts are rewritten to point at the
// sibling `@zeroae/antt` peerDependency (`../../antt/lib` and `../../antt/lib/native`), while
// intra-package mounts (such as `"AArch64": "../aarch64"` in `aarch64-user/antt-project.json`) are
// preserved verbatim. This keeps the installed package 100% read-only inside `node_modules`.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "dist", "npm");

const readJson = (file) => JSON.parse(fs.readFileSync(file, "utf8"));
const writeJson = (file, value) => fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n");

// Copy only `.antt` source files under `srcRoot` into `dstRoot`, never copying hidden directories,
// `.antt/` caches, `.xml` files, or other non-source artifacts.
function copyAnttSources(srcRoot, dstRoot) {
  let count = 0;
  for (const entry of fs.readdirSync(srcRoot, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const from = path.join(srcRoot, entry.name);
    const to = path.join(dstRoot, entry.name);
    if (entry.isDirectory()) {
      count += copyAnttSources(from, to);
    } else if (entry.isFile() && entry.name.endsWith(".antt")) {
      fs.mkdirSync(dstRoot, { recursive: true });
      fs.copyFileSync(from, to);
      count += 1;
    }
  }
  return count;
}

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });

// 1. Copy documentation and legal notices (including Arm ISA_A64_xml provenance NOTICE).
for (const file of ["README.md", "LICENSE", "NOTICE"]) {
  fs.copyFileSync(path.join(ROOT, file), path.join(OUT, file));
}

// 2. Emit clean staged package.json (strip repo-only dev scripts and any devDependencies).
const pkg = readJson(path.join(ROOT, "package.json"));
delete pkg.scripts;
delete pkg.devDependencies;
writeJson(path.join(OUT, "package.json"), pkg);

// 3. Stage each declared library's `.antt` sources and rewritten `antt-project.json`.
const libraries = pkg.antt?.libraries;
if (!libraries || typeof libraries !== "object" || Object.keys(libraries).length === 0) {
  throw new Error("package.json must declare non-empty antt.libraries");
}

for (const [libName, folder] of Object.entries(libraries)) {
  const from = path.join(ROOT, folder);
  const to = path.join(OUT, folder);
  const project = readJson(path.join(from, "antt-project.json"));
  const srcDir = project.src || "src";

  const copied = copyAnttSources(path.join(from, srcDir), path.join(to, srcDir));
  if (copied === 0) {
    throw new Error(`No .antt source files found for ${libName} under ${folder}/${srcDir}`);
  }

  // From `@zeroae/antt-aarch64/<folder>` to `@zeroae/antt/lib`.
  const anttLib = path.posix.relative(path.posix.join("antt-aarch64", folder), "antt/lib");
  for (const [mountName, mountPath] of Object.entries(project.mounts || {})) {
    if (mountPath === ".antt/lib" || mountPath.startsWith(".antt/lib/")) {
      project.mounts[mountName] = anttLib + mountPath.slice(".antt/lib".length);
    }
  }

  fs.mkdirSync(to, { recursive: true });
  writeJson(path.join(to, "antt-project.json"), project);
}

console.log(`Staged publishable npm package at ${OUT}`);
