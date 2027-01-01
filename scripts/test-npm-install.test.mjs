// Unit tests for Mode 2 `antt init` discovery verification in scripts/test-npm-install.mjs.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { verifyMode2Project } from "./test-npm-install.mjs";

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

function writeJson(file, value) {
  fs.writeFileSync(file, JSON.stringify(value, null, 2) + "\n");
}

function withReadOnlyFixture(fn, { setupPkg } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "antt-aarch64-m2-unit-"));
  const pkgDir = path.join(root, "unpacked", "@zeroae", "antt-aarch64");
  const consumerDir = path.join(root, "consumer");
  try {
    fs.mkdirSync(path.join(pkgDir, "aarch64"), { recursive: true });
    fs.mkdirSync(path.join(pkgDir, "aarch64-user"), { recursive: true });
    writeJson(path.join(pkgDir, "package.json"), {
      name: "@zeroae/antt-aarch64",
      version: "0.1.0",
      antt: {
        format: 1,
        libraries: {
          AArch64: "aarch64",
          AArch64User: "aarch64-user",
        },
      },
    });
    writeJson(path.join(pkgDir, "aarch64", "antt-project.json"), {
      name: "AArch64",
      src: "AArch64",
      mounts: { std: "../../antt/lib", native: "../../antt/lib/native" },
    });
    writeJson(path.join(pkgDir, "aarch64-user", "antt-project.json"), {
      name: "AArch64User",
      src: "AArch64User",
      mounts: { AArch64: "../aarch64", std: "../../antt/lib", native: "../../antt/lib/native" },
    });
    if (setupPkg) setupPkg({ root, pkgDir });
    chmodRecursive(pkgDir, 0o555);

    fs.mkdirSync(path.join(consumerDir, "src"), { recursive: true });
    fs.writeFileSync(path.join(consumerDir, "src", "Lib.antt"), "");

    return fn({ root, pkgDir, consumerDir });
  } finally {
    if (fs.existsSync(pkgDir)) chmodRecursive(pkgDir, 0o755);
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function linkLocalPackage(consumerDir, targetPkgDir) {
  const scopeDir = path.join(consumerDir, "node_modules", "@zeroae");
  fs.mkdirSync(scopeDir, { recursive: true });
  fs.symlinkSync(targetPkgDir, path.join(scopeDir, "antt-aarch64"), "junction");
}

test("Mode 2 accepts direct node_modules mounts under @zeroae/antt@0.0.261231 without .antt/pkg/", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    linkLocalPackage(consumerDir, pkgDir);
    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    const mode = verifyMode2Project({
      dir: consumerDir,
      projectName: "consumer_m2",
      pkgDir,
      anttPkgVersion: "0.0.261231",
      log: (msg) => logs.push(msg),
    });

    assert.equal(mode, "direct-node-modules");
    assert.equal(fs.existsSync(path.join(consumerDir, ".antt", "pkg")), false);
    assert.equal(logs.length, 1);
    assert.match(logs[0], /direct node_modules.*@zeroae\/antt@0\.0\.261231/);
  });
});

test("Mode 2 rejects direct node_modules mount when a target path is missing", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    // Only link aarch64; omit aarch64-user so the second direct mount target does not exist.
    const localPkgDir = path.join(consumerDir, "node_modules", "@zeroae", "antt-aarch64");
    fs.mkdirSync(localPkgDir, { recursive: true });
    fs.symlinkSync(path.join(pkgDir, "aarch64"), path.join(localPkgDir, "aarch64"), "junction");

    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64User.*does not exist/);
        return true;
      },
    );
    assert.deepEqual(logs, []);
  });
});

test("Mode 2 rejects direct node_modules mount when a target is a broken symlink", () => {
  withReadOnlyFixture(({ root, pkgDir, consumerDir }) => {
    linkLocalPackage(consumerDir, path.join(root, "does-not-exist"));
    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64.*does not exist/);
        return true;
      },
    );
    assert.deepEqual(logs, []);
  });
});

test("Mode 2 rejects direct node_modules mount when realpath points to a misdirected folder", () => {
  withReadOnlyFixture(({ root, pkgDir, consumerDir }) => {
    // Create a decoy package directory with identical subfolders at a different realpath.
    const decoyPkgDir = path.join(root, "decoy", "@zeroae", "antt-aarch64");
    fs.mkdirSync(path.join(decoyPkgDir, "aarch64"), { recursive: true });
    fs.mkdirSync(path.join(decoyPkgDir, "aarch64-user"), { recursive: true });
    linkLocalPackage(consumerDir, decoyPkgDir);

    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64.*unexpected target/);
        return true;
      },
    );
    assert.deepEqual(logs, []);
  });
});

test("Mode 2 rejects direct node_modules mount when AArch64User points to AArch64 folder", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    const localPkgDir = path.join(consumerDir, "node_modules", "@zeroae", "antt-aarch64");
    fs.mkdirSync(localPkgDir, { recursive: true });
    fs.symlinkSync(path.join(pkgDir, "aarch64"), path.join(localPkgDir, "aarch64"), "junction");
    fs.symlinkSync(path.join(pkgDir, "aarch64"), path.join(localPkgDir, "aarch64-user"), "junction");

    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64User.*unexpected target/);
        return true;
      },
    );
    assert.deepEqual(logs, []);
  });
});

test("Mode 2 preserves .antt/pkg/<name> symlink validation when antt init emits .antt/pkg/ mounts", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    const pkgLinkDir = path.join(consumerDir, ".antt", "pkg");
    fs.mkdirSync(pkgLinkDir, { recursive: true });
    fs.symlinkSync(path.join(pkgDir, "aarch64"), path.join(pkgLinkDir, "AArch64"), "junction");
    fs.symlinkSync(
      path.join(pkgDir, "aarch64-user"),
      path.join(pkgLinkDir, "AArch64User"),
      "junction",
    );
    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: ".antt/pkg/AArch64",
        AArch64User: ".antt/pkg/AArch64User",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    const mode = verifyMode2Project({
      dir: consumerDir,
      projectName: "consumer_m2",
      pkgDir,
      anttPkgVersion: "0.0.261231",
      log: (msg) => logs.push(msg),
    });

    assert.equal(mode, "dot-antt-pkg");
    assert.equal(logs.length, 1);
    assert.match(logs[0], /\.antt\/pkg\/<name>.*@zeroae\/antt@0\.0\.261231/);
  });
});

test("Mode 2 rejects missing or misdirected .antt/pkg/<name> symlinks", () => {
  withReadOnlyFixture(({ root, pkgDir, consumerDir }) => {
    const pkgLinkDir = path.join(consumerDir, ".antt", "pkg");
    const decoyDir = path.join(root, "decoy-user");
    fs.mkdirSync(pkgLinkDir, { recursive: true });
    fs.mkdirSync(decoyDir, { recursive: true });
    fs.symlinkSync(path.join(pkgDir, "aarch64"), path.join(pkgLinkDir, "AArch64"), "junction");
    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: ".antt/pkg/AArch64",
        AArch64User: ".antt/pkg/AArch64User",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    // Missing AArch64User symlink
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /did not create.*AArch64User/);
        return true;
      },
    );
    assert.deepEqual(logs, []);

    // Misdirected AArch64User symlink
    fs.symlinkSync(decoyDir, path.join(pkgLinkDir, "AArch64User"), "junction");
    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: (msg) => logs.push(msg),
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64User.*unexpected target/);
        return true;
      },
    );
    assert.deepEqual(logs, []);
  });
});

test("Mode 2 preserves @zeroae/antt@0.0.261222 fallback synthesis when neither mount nor .antt/pkg/ exists", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    const projFile = path.join(consumerDir, "antt-project.json");
    writeJson(projFile, {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
      },
      "native-extensions": ["nat"],
    });

    const logs = [];
    const mode = verifyMode2Project({
      dir: consumerDir,
      projectName: "consumer_m2",
      pkgDir,
      anttPkgVersion: "0.0.261222",
      log: (msg) => logs.push(msg),
    });

    assert.equal(mode, "legacy-fallback");
    assert.equal(logs.length, 1);
    assert.match(logs[0], /@zeroae\/antt@0\.0\.261222.*direct node_modules.*\.antt\/pkg\/<name>/);

    const updated = JSON.parse(fs.readFileSync(projFile, "utf8"));
    assert.equal(updated.mounts.AArch64, ".antt/pkg/AArch64");
    assert.equal(updated.mounts.AArch64User, ".antt/pkg/AArch64User");
    assert.equal(
      fs.realpathSync(path.join(consumerDir, ".antt", "pkg", "AArch64")),
      fs.realpathSync(path.join(pkgDir, "aarch64")),
    );
    assert.equal(
      fs.realpathSync(path.join(consumerDir, ".antt", "pkg", "AArch64User")),
      fs.realpathSync(path.join(pkgDir, "aarch64-user")),
    );
    assert.equal(fs.readFileSync(path.join(consumerDir, ".antt", ".gitignore"), "utf8"), "*\n");
  });
});

test("Mode 2 legacy fallback rejects misdirected package.json#antt.libraries target without creating .antt/pkg", () => {
  withReadOnlyFixture(
    ({ pkgDir, consumerDir }) => {
      const projFile = path.join(consumerDir, "antt-project.json");
      const initialMounts = {
        std: ".antt/lib",
        native: ".antt/lib/native",
      };
      writeJson(projFile, {
        name: "consumer_m2",
        mounts: initialMounts,
        "native-extensions": ["nat"],
      });

      const logs = [];
      assert.throws(
        () =>
          verifyMode2Project({
            dir: consumerDir,
            projectName: "consumer_m2",
            pkgDir,
            anttPkgVersion: "0.0.261222",
            log: (msg) => logs.push(msg),
          }),
        (err) => {
          assert.equal(err.code, "ERR_ASSERTION");
          assert.match(err.message, /AArch64User/);
          return true;
        },
      );
      assert.equal(
        fs.lstatSync(path.join(consumerDir, ".antt", "pkg"), { throwIfNoEntry: false }),
        undefined,
        "invalid legacy fallback target must not create .antt/pkg",
      );
      assert.deepEqual(JSON.parse(fs.readFileSync(projFile, "utf8")).mounts, initialMounts);
      assert.deepEqual(logs, []);
    },
    {
      setupPkg: ({ root, pkgDir }) => {
        const decoyDir = path.join(root, "decoy-user");
        fs.mkdirSync(decoyDir, { recursive: true });
        const pkgJsonPath = path.join(pkgDir, "package.json");
        const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
        pkgJson.antt.libraries.AArch64User = path.relative(pkgDir, decoyDir);
        writeJson(pkgJsonPath, pkgJson);
      },
    },
  );
});

test("Mode 2 legacy fallback rejects missing relative path in package.json#antt.libraries without creating .antt/pkg", () => {
  withReadOnlyFixture(
    ({ pkgDir, consumerDir }) => {
      const projFile = path.join(consumerDir, "antt-project.json");
      const initialMounts = {
        std: ".antt/lib",
        native: ".antt/lib/native",
      };
      writeJson(projFile, {
        name: "consumer_m2",
        mounts: initialMounts,
        "native-extensions": ["nat"],
      });

      const logs = [];
      assert.throws(
        () =>
          verifyMode2Project({
            dir: consumerDir,
            projectName: "consumer_m2",
            pkgDir,
            anttPkgVersion: "0.0.261222",
            log: (msg) => logs.push(msg),
          }),
        (err) => {
          assert.equal(err.code, "ERR_ASSERTION");
          assert.match(err.message, /AArch64User/);
          return true;
        },
      );
      assert.equal(
        fs.lstatSync(path.join(consumerDir, ".antt", "pkg"), { throwIfNoEntry: false }),
        undefined,
        "missing legacy fallback path must not create .antt/pkg",
      );
      assert.deepEqual(JSON.parse(fs.readFileSync(projFile, "utf8")).mounts, initialMounts);
      assert.deepEqual(logs, []);
    },
    {
      setupPkg: ({ pkgDir }) => {
        const pkgJsonPath = path.join(pkgDir, "package.json");
        const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
        pkgJson.antt.libraries.AArch64User = "missing-user";
        writeJson(pkgJsonPath, pkgJson);
      },
    },
  );
});

test("Mode 2 legacy fallback rejects missing unpacked library folder without creating .antt/pkg", () => {
  withReadOnlyFixture(
    ({ pkgDir, consumerDir }) => {
      const projFile = path.join(consumerDir, "antt-project.json");
      const initialMounts = {
        std: ".antt/lib",
        native: ".antt/lib/native",
      };
      writeJson(projFile, {
        name: "consumer_m2",
        mounts: initialMounts,
        "native-extensions": ["nat"],
      });

      const logs = [];
      assert.throws(
        () =>
          verifyMode2Project({
            dir: consumerDir,
            projectName: "consumer_m2",
            pkgDir,
            anttPkgVersion: "0.0.261222",
            log: (msg) => logs.push(msg),
          }),
        (err) => {
          assert.equal(err.code, "ERR_ASSERTION");
          assert.match(err.message, /AArch64User.*does not exist/);
          return true;
        },
      );
      assert.equal(
        fs.lstatSync(path.join(consumerDir, ".antt", "pkg"), { throwIfNoEntry: false }),
        undefined,
        "missing unpacked library folder must not create .antt/pkg",
      );
      assert.deepEqual(JSON.parse(fs.readFileSync(projFile, "utf8")).mounts, initialMounts);
      assert.deepEqual(logs, []);
    },
    {
      setupPkg: ({ pkgDir }) => {
        fs.rmSync(path.join(pkgDir, "aarch64-user"), { recursive: true, force: true });
      },
    },
  );
});

test("Mode 2 rejects unrecognized antt init mount layouts with version, observed mounts, and .antt/pkg presence", () => {
  const cases = [
    {
      label: "partial direct mount (AArch64 only)",
      anttPkgVersion: "0.0.261231",
      createDotAnttPkg: false,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
      },
    },
    {
      label: "mixed direct and .antt/pkg/ mounts",
      anttPkgVersion: "0.0.261231",
      createDotAnttPkg: true,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: ".antt/pkg/AArch64User",
      },
    },
    {
      label: "wrong relative path prefix (./)",
      anttPkgVersion: "0.0.261231",
      createDotAnttPkg: false,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "./node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "./node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
    },
    {
      label: "wrong relative path prefix (../)",
      anttPkgVersion: "0.0.261231",
      createDotAnttPkg: false,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "../node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "../node_modules/@zeroae/antt-aarch64/aarch64-user",
      },
    },
    {
      label: "missing library mounts on non-0.0.261222 version",
      anttPkgVersion: "0.0.261231",
      createDotAnttPkg: false,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
      },
    },
    {
      label: "missing library mounts on 0.0.261222 when .antt/pkg exists",
      anttPkgVersion: "0.0.261222",
      createDotAnttPkg: true,
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
      },
    },
  ];

  for (const tc of cases) {
    withReadOnlyFixture(({ pkgDir, consumerDir }) => {
      linkLocalPackage(consumerDir, pkgDir);
      if (tc.createDotAnttPkg) {
        fs.mkdirSync(path.join(consumerDir, ".antt", "pkg"), { recursive: true });
      }
      writeJson(path.join(consumerDir, "antt-project.json"), {
        name: "consumer_m2",
        mounts: tc.mounts,
        "native-extensions": ["nat"],
      });

      const logs = [];
      assert.throws(
        () =>
          verifyMode2Project({
            dir: consumerDir,
            projectName: "consumer_m2",
            pkgDir,
            anttPkgVersion: tc.anttPkgVersion,
            log: (msg) => logs.push(msg),
          }),
        (err) => {
          assert.equal(err.code, "ERR_ASSERTION", `${tc.label}: expected ERR_ASSERTION`);
          assert.ok(
            err.message.includes(`@zeroae/antt@${tc.anttPkgVersion}`),
            `${tc.label}: message missing version: ${err.message}`,
          );
          assert.ok(
            err.message.includes(`mounts=${JSON.stringify(tc.mounts)}`),
            `${tc.label}: message missing observed mounts: ${err.message}`,
          );
          assert.ok(
            err.message.includes(`.antt/pkg exists=${tc.createDotAnttPkg}`),
            `${tc.label}: message missing .antt/pkg presence: ${err.message}`,
          );
          assert.ok(
            err.message.includes("node_modules/@zeroae/antt-aarch64/{aarch64,aarch64-user}") &&
              err.message.includes(".antt/pkg/{AArch64,AArch64User}"),
            `${tc.label}: message should document expected native mount layouts: ${err.message}`,
          );
          return true;
        },
        `${tc.label}: expected verifyMode2Project to reject`,
      );
      assert.deepEqual(logs, [], `${tc.label}: must not log verified on rejection`);
    });
  }
});

for (const anttPkgVersion of ["0.0.261222", "0.0.261231"]) {
  test(`Mode 2 detects dangling .antt/pkg symlink on @zeroae/antt@${anttPkgVersion} and rejects with .antt/pkg exists=true`, () => {
    withReadOnlyFixture(({ root, pkgDir, consumerDir }) => {
      linkLocalPackage(consumerDir, pkgDir);
      fs.mkdirSync(path.join(consumerDir, ".antt"), { recursive: true });
      fs.symlinkSync(
        path.join(root, "does-not-exist"),
        path.join(consumerDir, ".antt", "pkg"),
        "junction",
      );
      const mounts = {
        std: ".antt/lib",
        native: ".antt/lib/native",
      };
      writeJson(path.join(consumerDir, "antt-project.json"), {
        name: "consumer_m2",
        mounts,
        "native-extensions": ["nat"],
      });

      const logs = [];
      assert.throws(
        () =>
          verifyMode2Project({
            dir: consumerDir,
            projectName: "consumer_m2",
            pkgDir,
            anttPkgVersion,
            log: (msg) => logs.push(msg),
          }),
        (err) => {
          assert.equal(err.code, "ERR_ASSERTION", `${anttPkgVersion}: expected ERR_ASSERTION`);
          assert.ok(
            err.message.includes(`@zeroae/antt@${anttPkgVersion}`),
            `${anttPkgVersion}: message missing version: ${err.message}`,
          );
          assert.ok(
            err.message.includes(`mounts=${JSON.stringify(mounts)}`),
            `${anttPkgVersion}: message missing observed mounts: ${err.message}`,
          );
          assert.ok(
            err.message.includes(".antt/pkg exists=true"),
            `${anttPkgVersion}: message should report .antt/pkg exists=true: ${err.message}`,
          );
          return true;
        },
      );
      assert.deepEqual(logs, [], `${anttPkgVersion}: must not log on rejection`);
    });
  });
}

test("Mode 2 rejects auto-mounted repo-only AArch64Demo alongside direct node_modules mounts", () => {
  withReadOnlyFixture(({ pkgDir, consumerDir }) => {
    linkLocalPackage(consumerDir, pkgDir);
    writeJson(path.join(consumerDir, "antt-project.json"), {
      name: "consumer_m2",
      mounts: {
        std: ".antt/lib",
        native: ".antt/lib/native",
        AArch64: "node_modules/@zeroae/antt-aarch64/aarch64",
        AArch64User: "node_modules/@zeroae/antt-aarch64/aarch64-user",
        AArch64Demo: "node_modules/@zeroae/antt-aarch64/aarch64-demo",
      },
      "native-extensions": ["nat"],
    });

    assert.throws(
      () =>
        verifyMode2Project({
          dir: consumerDir,
          projectName: "consumer_m2",
          pkgDir,
          anttPkgVersion: "0.0.261231",
          log: () => {},
        }),
      (err) => {
        assert.equal(err.code, "ERR_ASSERTION");
        assert.match(err.message, /AArch64Demo/);
        return true;
      },
    );
  });
});
