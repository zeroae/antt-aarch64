#!/usr/bin/env node
// End-to-end verification of @zeroae/antt-aarch64 npm packaging and read-only Mode 1 & Mode 2 install.
//
// Stages dist/npm/, packs it with `npm pack`, unpacks that tarball into an isolated scratch
// `node_modules/@zeroae/antt-aarch64` beside symlinked `@zeroae/antt`, verifies exact byte-for-byte
// `.antt` parity and zero leaked non-package/XML files, makes the unpacked package READ-ONLY
// (`chmod -R 0555`, simulating read-only `pnpm` stores), and checks zero-axiom, zero-warning
// consumer projects with `--no-cache` and zero writes into `node_modules` under:
//   - Mode 1: direct `node_modules/@zeroae/antt-aarch64/...` mounts (standalone `AArch64` and
//     combined `AArch64` + `AArch64User`)
//   - Mode 2: native `antt init` discovery (direct `node_modules/@zeroae/antt-aarch64/...` mounts
//     or `.antt/pkg/<name>` symlinks, with fallback link synthesis from unpacked
//     `package.json#antt.libraries` restricted to `@zeroae/antt@0.0.261222`)
// plus an `AxiomNotAccepted` refusal check confirming unaccepted axioms are rejected with exit 1.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST = path.join(ROOT, "dist", "npm");

// Independent source of truth for the published libraries (not read from package.json).
const LIBRARIES = {
  AArch64: { folder: "aarch64", srcDir: "AArch64" },
  AArch64User: { folder: "aarch64-user", srcDir: "AArch64User" },
};

const EXPECTED_FILES = ["aarch64", "aarch64-user", "README.md", "LICENSE", "NOTICE"];
// Strict SemVer 2.0.0 grammar (https://semver.org/#is-there-a-suggested-regular-expression-regex-to-check-a-semver-string).
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

// Self-test strict SemVer 2.0.0 validation (zero extra runtime cost).
for (const valid of ["0.0.1", "0.1.0", "1.0.0-rc.1+build.2"]) {
  assert.match(valid, SEMVER_RE, `SEMVER_RE must accept valid SemVer 2.0.0: ${valid}`);
}
for (const invalid of ["01.2.3", "1.2.3-01", "1.2.3-beta..1", "1.2.3+", "1.2.3-"]) {
  assert.doesNotMatch(invalid, SEMVER_RE, `SEMVER_RE must reject invalid SemVer 2.0.0: ${invalid}`);
}
const LEGACY_ANTT_INIT_FALLBACK_VERSION = "0.0.261222";
const UNACCEPTED_AXIOM = "Prim.Axiom.lem";
const UNACCEPTED_AXIOM_DECL = "bad_lem";

function run(cmd, args, cwd) {
  execFileSync(cmd, args, { cwd, stdio: "inherit" });
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n");
}

function listFiles(dir, base = dir) {
  return fs
    .readdirSync(dir, { withFileTypes: true })
    .flatMap((entry) => {
      const full = path.join(dir, entry.name);
      return entry.isDirectory()
        ? listFiles(full, base)
        : [path.relative(base, full).split(path.sep).join("/")];
    })
    .sort();
}

function snapshotTree(dir, base = dir) {
  const entries = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const rel = path.relative(base, full).split(path.sep).join("/");
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink()) {
      entries.push(`L:${rel}->${fs.readlinkSync(full)}`);
    } else if (st.isDirectory()) {
      entries.push(`D:${rel}`);
      entries.push(...snapshotTree(full, base));
    } else {
      entries.push(`F:${rel}:${st.size}:${st.mtimeMs}`);
    }
  }
  return entries.sort();
}

function chmodRecursive(target, mode) {
  const st = fs.lstatSync(target);
  if (st.isSymbolicLink()) return;
  if (st.isDirectory()) {
    for (const entry of fs.readdirSync(target)) {
      chmodRecursive(path.join(target, entry), mode);
    }
  }
  fs.chmodSync(target, mode);
}

function inspectPathEntry(target) {
  try {
    fs.lstatSync(target);
    return "exists";
  } catch (err) {
    if (err?.code === "ENOENT") {
      return "missing";
    }
    if (err?.code === "ENOTDIR") {
      return "not-a-directory";
    }
    throw err;
  }
}

function isDirectRun() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

function writeConsumerSources(dir, source) {
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "Lib.antt"), "pub mod Check\n");
  fs.writeFileSync(path.join(dir, "src", "Check.antt"), source);
}

function writeProject(dir, name, mounts) {
  const project = { name, mounts, "native-extensions": ["nat"] };
  writeJson(path.join(dir, "antt-project.json"), project);
}

function hasWarnings(out) {
  return /^([^ ].*(:[0-9]+:[0-9]+|\.antt)|antt): warning: /m.test(out);
}

function hasAxioms(out) {
  return /^[^ ].*: axiom: /m.test(out);
}

function hasHoles(out) {
  return /, [1-9][0-9]* with holes/.test(out);
}

function checkAccepted(dir, checkArgs) {
  const { status, error, stdout, stderr } = spawnSync("node", checkArgs, {
    cwd: dir,
    encoding: "utf8",
  });
  if (error) throw error;
  const out = stdout + stderr;
  process.stdout.write(out);
  assert.equal(status, 0, `${dir}: expected exit 0, got ${status}`);
  assert.ok(!hasWarnings(out), `${dir}: checker emitted warnings`);
  assert.ok(!hasAxioms(out), `${dir}: checker admitted with unexpected axioms`);
  assert.ok(!hasHoles(out), `${dir}: checker admitted with open holes`);
  assert.match(
    out,
    /^src\/Check\.antt: [1-9][0-9]* declaration\(s\) admitted, 0 rejected, 0 with holes(; native code enabled.*)?$/m,
    `${dir}: src/Check.antt verdict line missing or unexpected`,
  );
}

// Checks a consumer that imports the installed libraries alongside an unaccepted axiom.
// Must fail with exit 1, zero warnings, 0 rejected declarations, and the single exact
// `AxiomNotAccepted` diagnostic naming the axiom and offending consumer module.
function checkAxiomRefused(dir, projectName, axiom, checkArgs) {
  const { status, error, stdout, stderr } = spawnSync("node", checkArgs, {
    cwd: dir,
    encoding: "utf8",
  });
  if (error) throw error;
  const out = stdout + stderr;
  process.stdout.write(out);
  assert.equal(status, 1, `${dir}: expected exit 1 for unaccepted axiom ${axiom}, got ${status}`);
  assert.ok(!hasWarnings(out), `${dir}: checker emitted warnings`);
  assert.ok(!hasHoles(out), `${dir}: checker reported open holes`);
  assert.match(
    out,
    /^src\/Check\.antt: [1-9][0-9]* declaration\(s\) admitted, 0 rejected, 0 with holes(; native code enabled.*)?$/m,
    `${dir}: src/Check.antt verdict line did not match AxiomNotAccepted contract`,
  );
  assert.match(
    out,
    /1 over an axiom that is not accepted, [1-9][0-9]* declaration\(s\) admitted, 0 not, in /,
    `${dir}: summary line did not report axiom refusal with 0 rejected declarations`,
  );
  const axiomLines = out.split("\n").filter((line) => /^[^ ].*: axiom: /.test(line));
  assert.equal(axiomLines.length, 1, `${dir}: expected exactly one axiom line, got ${axiomLines.length}`);
  assert.ok(
    axiomLines[0].endsWith(`: axiom: ${axiom}`),
    `${dir}: expected axiom line for ${axiom}, got: ${axiomLines[0]}`,
  );

  // Diagnostic error lines have capitalized error kinds (`<file>: <Kind>: ...` or `<file>:<line>:<col>: <Kind>: ...`).
  const errors = out
    .split("\n")
    .filter((line) => /^\S.*?: [A-Z][A-Za-z0-9_]*: /.test(line));
  assert.equal(errors.length, 1, `${dir}: expected exactly one diagnostic error, got ${errors.length}`);
  assert.ok(
    errors[0].includes(`: AxiomNotAccepted: this check does not accept the axiom \`${axiom}\``) &&
      errors[0].includes(`\`${projectName}.Check\``),
    `${dir}: unexpected AxiomNotAccepted diagnostic: ${errors[0]}`,
  );
}

// Verifies the Mode 2 `antt init` project output in `dir` against the unpacked read-only `pkgDir`.
export function verifyMode2Project({ dir, projectName, pkgDir, anttPkgVersion, log = console.log }) {
  const projFile = path.join(dir, "antt-project.json");
  assert.ok(fs.existsSync(projFile), `antt init did not create ${projFile}`);
  assert.ok(fs.existsSync(path.join(dir, "src", "Lib.antt")), `antt init did not create src/Lib.antt`);

  const project = readJson(projFile);
  assert.equal(project.name, projectName);
  assert.ok(project.mounts?.std, "antt init must configure std mount");
  assert.ok(project.mounts?.native, "antt init must configure native mount");
  assert.equal(
    project.mounts?.AArch64Demo,
    undefined,
    "antt init must never auto-mount repo-only AArch64Demo",
  );

  const pkgLinkDir = path.join(dir, ".antt", "pkg");
  const hasNativeDirectDiscovery = Object.entries(LIBRARIES).every(
    ([libName, { folder }]) =>
      project.mounts?.[libName] === `node_modules/@zeroae/antt-aarch64/${folder}`,
  );
  const hasNativePkgDiscovery = Object.entries(LIBRARIES).every(
    ([libName]) => project.mounts?.[libName] === `.antt/pkg/${libName}`,
  );

  if (hasNativeDirectDiscovery) {
    for (const [libName, { folder }] of Object.entries(LIBRARIES)) {
      const mountRel = project.mounts[libName];
      const mountPath = path.resolve(dir, mountRel);
      assert.ok(
        fs.existsSync(mountPath),
        `Mode 2: antt init direct mount ${libName} (${mountRel}) does not exist at ${mountPath}`,
      );
      assert.equal(
        fs.realpathSync(mountPath),
        fs.realpathSync(path.join(pkgDir, folder)),
        `Mode 2: antt init direct mount ${libName} (${mountRel}) points to unexpected target`,
      );
    }
    log(
      `Mode 2: verified native \`antt init\` direct node_modules discovery (@zeroae/antt@${anttPkgVersion})`,
    );
    return "direct-node-modules";
  }

  if (hasNativePkgDiscovery) {
    for (const [libName, { folder }] of Object.entries(LIBRARIES)) {
      const linkPath = path.join(pkgLinkDir, libName);
      assert.ok(fs.existsSync(linkPath), `antt init did not create ${linkPath}`);
      assert.equal(
        fs.realpathSync(linkPath),
        fs.realpathSync(path.join(pkgDir, folder)),
        `antt init link ${linkPath} points to unexpected target`,
      );
    }
    log(
      `Mode 2: verified native \`antt init\` .antt/pkg/<name> discovery (@zeroae/antt@${anttPkgVersion})`,
    );
    return "dot-antt-pkg";
  }

  const pkgLinkDirState = inspectPathEntry(pkgLinkDir);
  const pkgLinkDirExists = pkgLinkDirState === "exists";
  const canSynthesizeLegacyFallback =
    anttPkgVersion === LEGACY_ANTT_INIT_FALLBACK_VERSION &&
    project.mounts?.AArch64 === undefined &&
    project.mounts?.AArch64User === undefined &&
    pkgLinkDirState === "missing";

  assert.ok(
    canSynthesizeLegacyFallback,
    `Mode 2: unexpected antt init result on @zeroae/antt@${anttPkgVersion}: ` +
      `mounts=${JSON.stringify(project.mounts)}, .antt/pkg exists=${pkgLinkDirExists}` +
      `${pkgLinkDirState === "not-a-directory" ? " (.antt is not a directory)" : ""}. ` +
      `Expected direct node_modules/@zeroae/antt-aarch64/{aarch64,aarch64-user} or ` +
      `.antt/pkg/{AArch64,AArch64User} mounts; fallback synthesis is restricted strictly to ` +
      `@zeroae/antt@${LEGACY_ANTT_INIT_FALLBACK_VERSION} when neither AArch64 nor AArch64User ` +
      `mount nor .antt/pkg/ was emitted.`,
  );

  const discoveredPkg = readJson(path.join(pkgDir, "package.json"));
  const libs = discoveredPkg.antt?.libraries || {};
  assert.deepEqual(
    Object.keys(libs).sort(),
    ["AArch64", "AArch64User"],
    "unpacked package.json#antt.libraries must expose only AArch64 and AArch64User",
  );
  const realPkgDir = fs.realpathSync(pkgDir);
  const resolvedTargets = [];
  for (const [libName, { folder }] of Object.entries(LIBRARIES)) {
    assert.equal(
      libs[libName],
      folder,
      `Mode 2: unpacked package.json#antt.libraries.${libName} must be ${folder}, got ${JSON.stringify(libs[libName])}`,
    );
    const targetPath = path.resolve(pkgDir, libs[libName]);
    assert.ok(
      fs.existsSync(targetPath),
      `Mode 2: unpacked package.json#antt.libraries.${libName} (${libs[libName]}) does not exist at ${targetPath}`,
    );
    assert.equal(
      fs.realpathSync(targetPath),
      path.join(realPkgDir, folder),
      `Mode 2: unpacked package.json#antt.libraries.${libName} (${libs[libName]}) points to unexpected target`,
    );
    resolvedTargets.push([libName, targetPath]);
  }
  log(
    `Mode 2: \`antt init\` on @zeroae/antt@${anttPkgVersion} did not emit direct node_modules or .antt/pkg/<name> mounts; ` +
      "synthesizing .antt/pkg/<name> symlinks from unpacked package.json#antt.libraries",
  );
  fs.mkdirSync(pkgLinkDir, { recursive: true });
  if (!fs.existsSync(path.join(dir, ".antt", ".gitignore"))) {
    fs.writeFileSync(path.join(dir, ".antt", ".gitignore"), "*\n");
  }
  for (const [libName, targetPath] of resolvedTargets) {
    fs.symlinkSync(targetPath, path.join(pkgLinkDir, libName), "junction");
    project.mounts[libName] = `.antt/pkg/${libName}`;
  }
  writeJson(projFile, project);
  return "legacy-fallback";
}

// Prepares a Mode 2 consumer by invoking the installed `@zeroae/antt`'s `antt init` first.
// Snapshots consumer `node_modules` BEFORE `antt init` and verifies zero writes after `antt init`.
// Accepts both native `antt init` discovery layouts—direct `node_modules/@zeroae/antt-aarch64/...`
// mounts (verifying existence and realpath against the unpacked read-only package folders) and
// `.antt/pkg/<name>` symlinks—while restricting fallback synthesis from unpacked
// `package.json#antt.libraries` exclusively to `@zeroae/antt@0.0.261222` when `antt init` emits
// neither mount nor `.antt/pkg/`.
function prepareMode2Consumer(dir, projectName, pkgDir, assertNoSharedNmWrites, anttEnv) {
  // Mirror a real consumer with `node_modules/@zeroae/{antt,antt-aarch64}` installed locally.
  const localNmDir = path.join(dir, "node_modules");
  const localScope = path.join(localNmDir, "@zeroae");
  fs.mkdirSync(localScope, { recursive: true });
  fs.symlinkSync(anttEnv.anttHome, path.join(localScope, "antt"), "junction");
  fs.symlinkSync(pkgDir, path.join(localScope, "antt-aarch64"), "junction");

  const localNmBefore = snapshotTree(localNmDir);

  const initRes = spawnSync("node", [anttEnv.anttBin, "init", projectName], {
    cwd: dir,
    encoding: "utf8",
  });
  if (initRes.error) throw initRes.error;
  process.stdout.write(initRes.stdout + initRes.stderr);
  assert.equal(initRes.status, 0, `antt init failed in ${dir} with status ${initRes.status}`);

  assert.deepEqual(
    snapshotTree(localNmDir),
    localNmBefore,
    "Mode 2 (antt init): unexpected writes into consumer node_modules",
  );
  assertNoSharedNmWrites("Mode 2 (antt init)");

  verifyMode2Project({ dir, projectName, pkgDir, anttPkgVersion: anttEnv.anttPkgVersion });

  return localNmBefore;
}

function main() {
  // Resolve installed @zeroae/antt home so tests run offline with zero extra downloads.
  const anttHome = execFileSync("npx", ["-y", "@zeroae/antt", "home"], {
    cwd: ROOT,
    encoding: "utf8",
  }).trim();
  const anttPkgVersion = readJson(path.join(anttHome, "package.json")).version;
  const anttBin = path.join(anttHome, "bin", "antt.js");
  const jobs =
    process.env.ANTT_JOBS ||
    String(typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length);
  const checkArgs = [anttBin, "check", "--no-cache", "-j", jobs, "src"];
  const anttEnv = { anttHome, anttPkgVersion, anttBin };

  // 0a. Run Mode 2 discovery branch unit tests
  console.log("=== Mode 2 discovery branch unit tests ===");
  run(process.execPath, ["--test", path.join(ROOT, "scripts", "test-npm-install.test.mjs")], ROOT);

  // 0b. Assert root package.json contract
  const rootPkg = readJson(path.join(ROOT, "package.json"));
  assert.equal(rootPkg.name, "@zeroae/antt-aarch64");
  assert.match(
    rootPkg.version,
    SEMVER_RE,
    `root package.json version must be valid semver, got ${rootPkg.version}`,
  );
  assert.equal(rootPkg.exports, undefined, "root package.json must omit Node exports");
  assert.deepEqual(rootPkg.files, EXPECTED_FILES);
  assert.equal(rootPkg.peerDependencies?.["@zeroae/antt"], ">=0.0.261222");
  assert.deepEqual(rootPkg.scripts, {
    check: "./check.sh",
    "build:npm": "node scripts/build-npm.mjs",
    "test:npm": "node scripts/test-npm-install.mjs",
  });
  assert.deepEqual(rootPkg.antt, {
    format: 1,
    libraries: {
      AArch64: "aarch64",
      AArch64User: "aarch64-user",
    },
  });

  // 1. Stage dist/npm/
  run("node", [path.join(ROOT, "scripts", "build-npm.mjs")], ROOT);

  // 2. Pack and unpack tarball into isolated temp consumer layout
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "antt-aarch64-npm-test-"));
  const nmRoot = path.join(tmp, "node_modules");
  const nmScope = path.join(nmRoot, "@zeroae");
  const pkgDir = path.join(nmScope, "antt-aarch64");

  try {
    console.log("\n=== npm pack ===");
    const packDir = path.join(tmp, "pack");
    fs.mkdirSync(packDir);
    run("npm", ["pack", "--pack-destination", packDir, DIST], ROOT);
    const tarballs = fs.readdirSync(packDir).filter((name) => name.endsWith(".tgz"));
    assert.equal(tarballs.length, 1, `expected one tarball in ${packDir}, found ${tarballs.length}`);
    assert.equal(
      tarballs[0],
      `zeroae-antt-aarch64-${rootPkg.version}.tgz`,
      `packed tarball filename must match root package.json version (${rootPkg.version})`,
    );

    fs.mkdirSync(pkgDir, { recursive: true });
    // Symlink @zeroae/antt into node_modules/@zeroae/antt (matches npm/pnpm peerDependency layout).
    fs.symlinkSync(anttHome, path.join(nmScope, "antt"), "junction");
    // Unpack the tarball into node_modules/@zeroae/antt-aarch64.
    run("tar", ["-xzf", path.join(packDir, tarballs[0]), "-C", pkgDir, "--strip-components=1"], tmp);

    // 3. Verify unpacked tarball contents: exact whitelist, byte-for-byte parity, zero leakage
    const expectedPackedFiles = new Set(["package.json", "README.md", "LICENSE", "NOTICE"]);

    for (const file of ["README.md", "LICENSE", "NOTICE"]) {
      const packed = path.join(pkgDir, file);
      assert.ok(fs.existsSync(packed), `unpacked tarball lacks ${file}`);
      assert.ok(
        fs.readFileSync(packed).equals(fs.readFileSync(path.join(ROOT, file))),
        `unpacked tarball ${file} differs from root ${file}`,
      );
    }

    for (const [library, { folder, srcDir }] of Object.entries(LIBRARIES)) {
      expectedPackedFiles.add(`${folder}/antt-project.json`);
      const relSrcRoot = path.posix.join(folder, srcDir);
      const modules = listFiles(path.join(ROOT, folder, srcDir)).filter((rel) => rel.endsWith(".antt"));
      assert.ok(modules.length > 0, `no .antt module of ${library} found under ${relSrcRoot}/`);
      for (const rel of modules) {
        const relFromPkg = path.posix.join(relSrcRoot, rel);
        expectedPackedFiles.add(relFromPkg);
        const packed = path.join(pkgDir, ...relFromPkg.split("/"));
        assert.ok(fs.existsSync(packed), `unpacked tarball lacks ${relFromPkg} of ${library}`);
        assert.ok(
          fs.readFileSync(packed).equals(fs.readFileSync(path.join(ROOT, ...relFromPkg.split("/")))),
          `unpacked tarball ${relFromPkg} differs from source`,
        );
      }
    }

    const actualPackedFiles = listFiles(pkgDir);
    const unexpectedFiles = actualPackedFiles.filter((rel) => !expectedPackedFiles.has(rel));
    assert.deepEqual(
      unexpectedFiles,
      [],
      `unpacked tarball leaked unexpected files: ${unexpectedFiles.join(", ")}`,
    );
    const missingFiles = [...expectedPackedFiles].filter((rel) => !actualPackedFiles.includes(rel));
    assert.deepEqual(missingFiles, [], `unpacked tarball is missing files: ${missingFiles.join(", ")}`);

    // Verify clean staged package.json
    const stagedPkg = readJson(path.join(pkgDir, "package.json"));
    assert.equal(stagedPkg.name, "@zeroae/antt-aarch64");
    assert.equal(stagedPkg.version, rootPkg.version);
    assert.equal(stagedPkg.scripts, undefined, "staged package.json must strip scripts");
    assert.equal(stagedPkg.devDependencies, undefined, "staged package.json must strip devDependencies");
    assert.equal(stagedPkg.exports, undefined, "staged package.json must omit Node exports");
    assert.deepEqual(stagedPkg.files, EXPECTED_FILES);
    assert.equal(stagedPkg.peerDependencies?.["@zeroae/antt"], ">=0.0.261222");
    assert.deepEqual(stagedPkg.antt, {
      format: 1,
      libraries: {
        AArch64: "aarch64",
        AArch64User: "aarch64-user",
      },
    });

    // Verify rewritten library mounts
    const aarch64Project = readJson(path.join(pkgDir, "aarch64", "antt-project.json"));
    assert.equal(aarch64Project.name, "AArch64");
    assert.equal(aarch64Project.src, "AArch64");
    assert.deepEqual(aarch64Project.mounts, {
      std: "../../antt/lib",
      native: "../../antt/lib/native",
    });

    const aarch64UserProject = readJson(path.join(pkgDir, "aarch64-user", "antt-project.json"));
    assert.equal(aarch64UserProject.name, "AArch64User");
    assert.equal(aarch64UserProject.src, "AArch64User");
    assert.deepEqual(aarch64UserProject.mounts, {
      AArch64: "../aarch64",
      std: "../../antt/lib",
      native: "../../antt/lib/native",
    });

    // 4. Make unpacked package READ-ONLY (simulating pnpm store) and snapshot node_modules.
    chmodRecursive(pkgDir, 0o555);
    const nmSnapshotBefore = snapshotTree(nmRoot);
    const assertNoNodeModulesWrites = (label) => {
      assert.deepEqual(
        snapshotTree(nmRoot),
        nmSnapshotBefore,
        `${label}: unexpected writes into node_modules`,
      );
    };

    // Standalone AArch64 consumer (imports AArch64.Proofs.Proved without mounting AArch64User).
    const aarch64OnlySrc = `from AArch64.Proofs.Proved use allProved as aarch64_proved
from AArch64.Theory.Theorems use AllTheorems as AArch64AllTheorems

pub checked_aarch64 : AArch64AllTheorems
checked_aarch64 = aarch64_proved
`;

    // Combined consumer importing headline theorem bundles from both AArch64 and AArch64User, the
    // lemmas about a thread's views, what `CertWithin_of_WX` needs, and the results that Rattle imports
    // by module. `pub from` counts as a use, so nothing warns.
    const combinedSrc = `from AArch64.Proofs.Proved use allProved as aarch64_proved
pub from AArch64.Proofs.Proved use RcscSync, stepBarrier_dmb_ish_post
from AArch64.Theory.Theorems use AllTheorems as AArch64AllTheorems
from AArch64User.Proofs.Proved use allProved as aarch64_user_proved
pub from AArch64User.Proofs.Proved use
    CertWithin_of_WX, Closed-Steps_memory_grows, Instr-NeverInsnStuck, KernelAnswer_threads,
    KernelReq-Starts, KernelStep_initial, Prog-NotInsnStuck_bind, RunsWithin,
    RunsWithin_of_neverInsnStuck, Threads-all_set, UserAnswer_to_armMemory, WxGrows_refl,
    WxInvariant, WxMemory_init, cycleWithin_storesIn, drainMem_syncs_views,
    execInstr_neverInsnStuck, syncMem_syncs_views
from AArch64User.Theorems use AllTheorems as AArch64UserAllTheorems
pub from AArch64User.Proofs.Fair use
    drainAll, drainAllAux, drainAll_preserves_kernel_status, userStepCert_to_userStep
pub from AArch64User.Proofs.Plain use UserConfig-Valid_extends_baseline
pub from AArch64User.Proofs.WriteSafe use aarch64Isa_writeSafe

pub checked_aarch64 : AArch64AllTheorems
checked_aarch64 = aarch64_proved

pub checked_aarch64_user : AArch64UserAllTheorems
checked_aarch64_user = aarch64_user_proved
`;

    // Consumer attempting to use an unaccepted axiom alongside the installed libraries.
    const axiomRefusalSrc = `from AArch64.Proofs.Proved use allProved as aarch64_proved
from AArch64.Theory.Theorems use AllTheorems as AArch64AllTheorems
from AArch64User.Proofs.Proved use allProved as aarch64_user_proved
from AArch64User.Theorems use AllTheorems as AArch64UserAllTheorems
from Prim.Axiom use lem

pub checked_aarch64 : AArch64AllTheorems
checked_aarch64 = aarch64_proved

pub checked_aarch64_user : AArch64UserAllTheorems
checked_aarch64_user = aarch64_user_proved

pub ${UNACCEPTED_AXIOM_DECL} : (P : Type 0) → IsProp P → Dec P
${UNACCEPTED_AXIOM_DECL} P hp = lem {0} P hp
`;

    // ---- Mode 1: Direct node_modules mounts (read-only package) ----
    console.log("\n=== Mode 1a: direct node_modules mount (AArch64 standalone, read-only 0555) ===");
    const m1AArch64Dir = path.join(tmp, "m1-aarch64");
    fs.mkdirSync(m1AArch64Dir);
    writeConsumerSources(m1AArch64Dir, aarch64OnlySrc);
    writeProject(m1AArch64Dir, "consumer_m1_aarch64", {
      std: "../node_modules/@zeroae/antt/lib",
      native: "../node_modules/@zeroae/antt/lib/native",
      AArch64: "../node_modules/@zeroae/antt-aarch64/aarch64",
    });
    checkAccepted(m1AArch64Dir, checkArgs);
    assertNoNodeModulesWrites("Mode 1a");

    console.log("\n=== Mode 1b: direct node_modules mounts (AArch64 + AArch64User, read-only 0555) ===");
    const m1BothDir = path.join(tmp, "m1-both");
    fs.mkdirSync(m1BothDir);
    writeConsumerSources(m1BothDir, combinedSrc);
    writeProject(m1BothDir, "consumer_m1_both", {
      std: "../node_modules/@zeroae/antt/lib",
      native: "../node_modules/@zeroae/antt/lib/native",
      AArch64: "../node_modules/@zeroae/antt-aarch64/aarch64",
      AArch64User: "../node_modules/@zeroae/antt-aarch64/aarch64-user",
    });
    checkAccepted(m1BothDir, checkArgs);
    assertNoNodeModulesWrites("Mode 1b");

    // ---- Mode 2: native `antt init` discovery (direct `node_modules` mounts or `.antt/pkg/<name>` symlinks, read-only package) ----
    console.log(
      "\n=== Mode 2: native antt init discovery (direct node_modules or .antt/pkg/<name>, AArch64 + AArch64User, read-only 0555) ===",
    );
    const m2Dir = path.join(tmp, "m2-both");
    fs.mkdirSync(m2Dir);
    const m2LocalNmBefore = prepareMode2Consumer(m2Dir, "consumer_m2", pkgDir, assertNoNodeModulesWrites, anttEnv);
    writeConsumerSources(m2Dir, combinedSrc);
    checkAccepted(m2Dir, checkArgs);
    assertNoNodeModulesWrites("Mode 2 (antt check)");
    assert.deepEqual(
      snapshotTree(path.join(m2Dir, "node_modules")),
      m2LocalNmBefore,
      "Mode 2 (antt check): unexpected writes into consumer node_modules",
    );

    // ---- AxiomNotAccepted refusal check ----
    console.log(`\n=== AxiomNotAccepted refusal (${UNACCEPTED_AXIOM} alongside installed libraries) ===`);
    writeConsumerSources(m2Dir, axiomRefusalSrc);
    checkAxiomRefused(m2Dir, "consumer_m2", UNACCEPTED_AXIOM, checkArgs);
    assertNoNodeModulesWrites("AxiomNotAccepted refusal");
    assert.deepEqual(
      snapshotTree(path.join(m2Dir, "node_modules")),
      m2LocalNmBefore,
      "AxiomNotAccepted refusal: unexpected writes into consumer node_modules",
    );

    console.log(
      "\n=== PASS: unpacked @zeroae/antt-aarch64 tarball verified read-only (0555) across Mode 1, " +
        `Mode 2 (native antt init discovery: direct node_modules or .antt/pkg/<name>), and ${UNACCEPTED_AXIOM} AxiomNotAccepted refusal ===`,
    );
  } finally {
    if (fs.existsSync(pkgDir)) chmodRecursive(pkgDir, 0o755);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

if (isDirectRun()) {
  main();
}
