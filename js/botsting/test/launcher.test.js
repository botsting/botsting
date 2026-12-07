import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  main,
  findPython,
  pythonCandidates,
  compareVersions,
  scannerOk,
  isStableVersion,
  probe,
  MIN_SCANNER,
  LAUNCHER_VERSION,
  EXIT_LAUNCHER,
  SELF_MARK,
} from "../launcher.js";

const here = dirname(fileURLToPath(import.meta.url));
const fake = join(here, "fake-python.mjs");
const bin = join(here, "..", "bin", "botsting.js");

// A probe that answers from a table: {label: info|null}.
const table = (t) => (c) => t[c.label] ?? null;
const PLATFORMS = ["win32", "darwin", "linux"];

function capture() {
  const lines = { out: [], err: [] };
  return { lines, out: (s) => lines.out.push(s), err: (s) => lines.err.push(s) };
}

test("candidate order per platform", () => {
  assert.deepEqual(pythonCandidates("win32", {}).map((c) => c.label), ["python", "py -3", "python3"]);
  assert.deepEqual(pythonCandidates("darwin", {}).map((c) => c.label), ["python3", "python"]);
  assert.deepEqual(pythonCandidates("linux", {}).map((c) => c.label), ["python3", "python"]);
  const venvWin = pythonCandidates("win32", { VIRTUAL_ENV: "C:\\v" })[0].cmd;
  assert.match(venvWin, /Scripts[\\/]python\.exe$/);
  const venvNix = pythonCandidates("linux", { VIRTUAL_ENV: "/v" })[0].cmd;
  assert.match(venvNix, /bin[\\/]python$/);
  assert.deepEqual(pythonCandidates("linux", { BOTSTING_PYTHON: "/opt/py" }).map((c) => c.cmd), ["/opt/py"]);
});

test("only final releases at or above the minimum are accepted (review M4)", () => {
  for (const v of ["0.0.5", "0.0.6", "0.1.0", "1.0", "0.0.10"]) assert.equal(scannerOk(v), true, v);
  for (const v of ["0.0.5rc1", "0.0.5.dev1", "0.0.5a1", "0.0.5b2", "0.0.5.post1", "0.0.5+local", "0.0.4", "", "v0.0.5", "0.0.5 ", "x", null, 5]) {
    assert.equal(scannerOk(v), false, String(v));
  }
  assert.equal(isStableVersion("1.2.3.4"), true);
  assert.equal(isStableVersion("1.2.3.4.5"), false);
  assert.throws(() => compareVersions("0.0.5rc1", "0.0.5"));
});

test("a scanner reporting a pre-release is not ready", () => {
  const probeFn = table({ python3: { python: [3, 12, 0], botsting: "0.0.5rc1", exe: null } });
  assert.notEqual(findPython({ platform: "linux", env: {}, probeFn }).status, "ready");
});

test("version comparison", () => {
  assert.equal(compareVersions("0.0.5", "0.0.5"), 0);
  assert.equal(compareVersions("0.0.4", "0.0.5"), -1);
  assert.equal(compareVersions("0.1.0", "0.0.5"), 1);
  assert.equal(compareVersions("0.0.10", "0.0.9"), 1);
  assert.equal(compareVersions("1.0", "1.0.0"), 0);
});

for (const platform of PLATFORMS) {
  test(`${platform}: Python missing prints install steps and exits non-zero`, async () => {
    const c = capture();
    let spawned = false;
    const code = await main(["scan", "x"], { ...c, platform, env: {}, probeFn: () => null, spawnFn: () => (spawned = true) });
    assert.equal(code, EXIT_LAUNCHER);
    assert.equal(spawned, false);
    const text = c.lines.err.join("\n");
    assert.match(text, /needs Python 3\.11 or newer, and none was found/);
    assert.match(text, new RegExp(`pip install "botsting>=${MIN_SCANNER.replace(/\./g, "\\.")}"`));
    if (platform === "win32") assert.match(text, /winget install/);
    if (platform === "darwin") assert.match(text, /brew install/);
    if (platform === "linux") assert.match(text, /apt install/);
  });

  test(`${platform}: Python too old prints install steps and exits non-zero`, async () => {
    const c = capture();
    const first = pythonCandidates(platform, {})[0].label;
    const probeFn = table({ [first]: { python: [3, 10, 4], botsting: "0.0.5", exe: null } });
    const code = await main(["scan"], { ...c, platform, env: {}, probeFn, spawnFn: () => assert.fail("must not run") });
    assert.equal(code, EXIT_LAUNCHER);
    assert.match(c.lines.err.join("\n"), new RegExp(`needs Python 3\\.11 or newer; the Python found is older \\(${first.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")} is 3\\.10\\.4\\)`));
  });

  test(`${platform}: scanner missing prints the pip line and --install, exits non-zero`, async () => {
    const c = capture();
    const first = pythonCandidates(platform, {})[0].label;
    const probeFn = table({ [first]: { python: [3, 12, 0], botsting: null, exe: null } });
    const code = await main(["scan"], { ...c, platform, env: {}, probeFn, spawnFn: () => assert.fail("must not run") });
    assert.equal(code, EXIT_LAUNCHER);
    const text = c.lines.err.join("\n");
    assert.match(text, /the BotSting scanner is not installed in it/);
    assert.match(text, /-m pip install --upgrade "botsting>=/);
    assert.match(text, /npx botsting --install/);
  });

  test(`${platform}: scanner too old is named with both versions`, async () => {
    const c = capture();
    const first = pythonCandidates(platform, {})[0].label;
    const probeFn = table({ [first]: { python: [3, 12, 0], botsting: "0.0.1", exe: null } });
    const code = await main(["scan"], { ...c, platform, env: {}, probeFn, spawnFn: () => assert.fail("must not run") });
    assert.equal(code, EXIT_LAUNCHER);
    assert.match(c.lines.err.join("\n"), new RegExp(`is 0\\.0\\.1; this launcher needs ${MIN_SCANNER.replace(/\./g, "\\.")} or newer`));
  });

  test(`${platform}: a later candidate with the scanner wins over an earlier one without`, () => {
    const [a, b] = pythonCandidates(platform, {});
    const probeFn = table({
      [a.label]: { python: [3, 13, 0], botsting: null, exe: null },
      [b.label]: { python: [3, 11, 2], botsting: "0.0.5", exe: "/x/python" },
    });
    const found = findPython({ platform, env: {}, probeFn });
    assert.equal(found.status, "ready");
    assert.equal(found.candidate.label, b.label);
  });
}

test("--install runs pip only when asked, with the printed command", async () => {
  const c = capture();
  const calls = [];
  const spawnFn = (cmd, args) => {
    calls.push([cmd, args]);
    return fakeChild(0);
  };
  const probeFn = table({ python3: { python: [3, 12, 0], botsting: null, exe: "/usr/bin/python3.12" } });
  const code = await main(["--install"], { ...c, platform: "linux", env: {}, probeFn, spawnFn });
  assert.equal(code, 0);
  assert.deepEqual(calls, [["python3", ["-P", "-m", "pip", "install", "--upgrade", `botsting>=${MIN_SCANNER}`]]]);
  assert.match(c.lines.out[0], /^Running: /);
  // Not with other arguments, and not when there is no usable Python.
  assert.equal(await main(["--install", "scan"], { ...c, platform: "linux", env: {}, probeFn, spawnFn }), EXIT_LAUNCHER);
  assert.equal(await main(["--install"], { ...c, platform: "linux", env: {}, probeFn: () => null, spawnFn }), EXIT_LAUNCHER);
  assert.equal(calls.length, 1);
});

test("a scan with the scanner missing never runs pip", async () => {
  const c = capture();
  const probeFn = table({ python3: { python: [3, 12, 0], botsting: null, exe: null } });
  await main(["scan"], { ...c, platform: "linux", env: {}, probeFn, spawnFn: () => assert.fail("must not spawn") });
});

for (const platform of PLATFORMS) {
  test(`${platform}: a scanner installed as a command (uv tool, pipx) is used when no Python has it`, async () => {
    const c = capture();
    const first = pythonCandidates(platform, {})[0].label;
    const probeFn = table({
      [first]: { python: [3, 12, 0], botsting: null, exe: null },
      "/home/u/.local/bin/botsting": { python: null, botsting: "0.0.5", exe: null },
    });
    const commandsFn = () => [{ kind: "command", cmd: "/home/u/.local/bin/botsting", args: [], label: "/home/u/.local/bin/botsting" }];
    const calls = [];
    const spawnFn = (cmd, args, opts) => {
      calls.push([cmd, args, opts.env?.[SELF_MARK]]);
      return fakeChild(1);
    };
    const code = await main(["scan", "--target", "toy:vulnerable"], { ...c, platform, env: {}, probeFn, spawnFn, commandsFn });
    assert.equal(code, 1);
    assert.deepEqual(calls, [["/home/u/.local/bin/botsting", ["scan", "--target", "toy:vulnerable"], "1"]]);
  });
}

test("an old botsting command is named, with the upgrade steps; --install leaves it alone", async () => {
  const c = capture();
  const probeFn = table({ "/opt/bin/botsting": { python: null, botsting: "0.0.3", exe: null } });
  const commandsFn = () => [{ kind: "command", cmd: "/opt/bin/botsting", args: [], label: "/opt/bin/botsting" }];
  const spawnFn = () => assert.fail("must not spawn");
  assert.equal(await main(["scan"], { ...c, platform: "linux", env: {}, probeFn, spawnFn, commandsFn }), EXIT_LAUNCHER);
  const text = c.lines.err.join("\n");
  assert.match(text, /botsting command on PATH is 0\.0\.3/);
  assert.match(text, /pipx upgrade botsting/);
  assert.equal(await main(["--install"], { ...c, platform: "linux", env: {}, probeFn, spawnFn, commandsFn }), EXIT_LAUNCHER);
});

test("BOTSTING_PYTHON turns the PATH command off", () => {
  let asked = [];
  findPython({ platform: "linux", env: { BOTSTING_PYTHON: "/opt/py" }, probeFn: (cand) => (asked.push(cand.label), null) });
  assert.deepEqual(asked, ["/opt/py"]);
});

test("the launcher stops when it finds itself on PATH", () => {
  const r = spawnSync(process.execPath, [bin, "scan"], { encoding: "utf8", env: { ...process.env, [SELF_MARK]: "1" } });
  assert.equal(r.status, EXIT_LAUNCHER);
  assert.match(r.stderr, /is this npm launcher, not the scanner/);
});

test("unknown engine is refused", async () => {
  const c = capture();
  assert.equal(await main(["scan"], { ...c, env: { BOTSTING_ENGINE: "rust" }, probeFn: () => null }), EXIT_LAUNCHER);
  assert.match(c.lines.err[0], /unknown BOTSTING_ENGINE "rust"/);
});

// Happy path through real processes: node runs fake-python.mjs as the "interpreter".
const stub = [{ cmd: process.execPath, args: [fake], label: "stub" }];

function runReal(argv, env) {
  // Runs main() in a child node so stdio inheritance and exit codes are real.
  const code = `import { main } from ${JSON.stringify(new URL("../launcher.js", import.meta.url).href)};
process.exitCode = await main(${JSON.stringify(argv)}, { candidates: ${JSON.stringify(stub)} });`;
  return spawnSync(process.execPath, ["--input-type=module", "-e", code], { encoding: "utf8", env: { ...process.env, ...env } });
}

test("happy path: arguments and exit code pass through unchanged", () => {
  const args = ["scan", "--target", "http://127.0.0.1:8000/chat", "--name", "a b \"c\"", "ünï", "--", "-x"];
  for (const exit of ["0", "1", "2", "7"]) {
    const r = runReal(args, { FAKE_BOTSTING: "0.0.5", FAKE_EXIT: exit });
    assert.equal(r.status, Number(exit), r.stderr);
    const line = r.stdout.split(/\r?\n/).find((l) => l.startsWith("FAKE-RUN "));
    assert.deepEqual(JSON.parse(line.slice(9)), ["-P", "-m", "botsting", ...args]);
  }
});

test("--version prints both versions", () => {
  const r = runReal(["--version"], { FAKE_BOTSTING: "0.0.7", FAKE_PY_VERSION: "3.12.4" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, new RegExp(`botsting ${LAUNCHER_VERSION.replace(/\./g, "\\.")} \\(npm launcher\\)`));
  assert.match(r.stdout, /scanner: botsting 0\.0\.7 \(Python 3\.12\.4/);
  const missing = runReal(["--version"], { FAKE_PY_FAIL: "1" });
  assert.equal(missing.status, EXIT_LAUNCHER);
  assert.match(missing.stdout, /scanner: not ready/);
});

test("the probe reads a real interpreter's answer (the stub)", () => {
  process.env.FAKE_BOTSTING = "0.0.5";
  try {
    const info = probe(stub[0]);
    assert.deepEqual(info.python, [3, 12, 1]);
    assert.equal(info.botsting, "0.0.5");
  } finally {
    delete process.env.FAKE_BOTSTING;
  }
  assert.equal(probe({ cmd: "botsting-no-such-python-xyz", args: [], label: "x" }), null);
});

test("the bin entry runs and reports the launcher version", () => {
  const r = spawnSync(process.execPath, [bin, "--version"], { encoding: "utf8", env: { ...process.env, BOTSTING_PYTHON: "botsting-no-such-python-xyz" } });
  assert.equal(r.status, EXIT_LAUNCHER);
  assert.match(r.stdout, new RegExp(`botsting ${LAUNCHER_VERSION.replace(/\./g, "\\.")} \\(npm launcher\\)`));
});

function fakeChild(code) {
  const handlers = {};
  const child = {
    on(ev, fn) {
      handlers[ev] = fn;
      if (ev === "exit") queueMicrotask(() => fn(code, null));
      return child;
    },
    kill() {},
  };
  return child;
}

// ---- review 1 MUSTs, with real files and processes

import { mkdtempSync, writeFileSync, mkdirSync, symlinkSync, existsSync, chmodSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { commandCandidates, runAttached } from "../launcher.js";

test("M2: PATH is searched past npm's own botsting to the real scanner command", () => {
  const root = mkdtempSync(join(tmpdir(), "bsl-path-"));
  const npmBin = join(root, "proj", "node_modules", ".bin");
  const npmPkg = join(root, "proj", "node_modules", "botsting", "bin");
  const local = join(root, "home", ".local", "bin");
  for (const d of [npmBin, npmPkg, local]) mkdirSync(d, { recursive: true });
  const win = process.platform === "win32";
  const name = win ? "botsting.exe" : "botsting";
  writeFileSync(join(npmPkg, "botsting.js"), "#!/usr/bin/env node\n");
  if (win) {
    writeFileSync(join(npmBin, "botsting.cmd"), "@node botsting.js %*"); // npm's Windows shim
    writeFileSync(join(npmBin, "botsting.ps1"), "node botsting.js\r\n");
  } else {
    symlinkSync(join(npmPkg, "botsting.js"), join(npmBin, "botsting")); // npm's POSIX shim: a link to the launcher
  }
  const elsewhere = join(root, "tools");
  mkdirSync(elsewhere);
  writeFileSync(join(elsewhere, name), win ? "" : "#!/usr/bin/env node\nconsole.log('a node tool')\n"); // a node script outside node_modules
  writeFileSync(join(local, name), win ? "MZ" : "#!/home/u/.local/share/uv/tools/botsting/bin/python\n");
  if (!win) for (const f of [join(local, name), join(elsewhere, name)]) chmodSync(f, 0o755);
  const sep = win ? ";" : ":";
  const found = commandCandidates({ PATH: [npmBin, win ? "" : elsewhere, local].filter(Boolean).join(sep) }, process.platform);
  assert.deepEqual(found.map((c) => c.cmd), [realpathOf(join(local, name))]);
  assert.equal(commandCandidates({ PATH: npmBin }, process.platform).length, 0);
  assert.deepEqual(commandCandidates({ PATH: local, BOTSTING_PYTHON: "/x" }, process.platform), []);
});

function realpathOf(p) {
  return realpathSync(p);
}

test("M2: on Windows only botsting.exe counts; .cmd and .ps1 shims never do", () => {
  const W = (...parts) => parts.join(String.fromCharCode(92));
  const files = { [W("C:", "npm", "botsting.cmd")]: "x", [W("C:", "npm", "botsting.ps1")]: "x", [W("C:", "uv", "botsting.exe")]: "MZ" };
  const fs = {
    existsSync: (p) => p in files,
    statSync: () => ({ isFile: () => true }),
    realpathSync: (p) => p,
    readFileSync: (p) => Buffer.from(files[p] ?? ""),
  };
  const found = commandCandidates({ Path: [W("C:", "npm"), W("C:", "uv")].join(";") }, "win32", fs);
  assert.deepEqual(found.map((c) => c.cmd), [W("C:", "uv", "botsting.exe")]);
});

const POSIX = process.platform !== "win32";

test("M3: SIGINT or SIGTERM sent to the launcher alone reaches the scanner, and the launcher waits for it", { skip: !POSIX && "POSIX signals" }, async () => {
  for (const sig of ["SIGINT", "SIGTERM"]) {
    const dir = mkdtempSync(join(tmpdir(), "bsl-sig-"));
    const marker = join(dir, "got");
    // The "scanner": records the signal it gets, then exits 130 after a short cleanup.
    const scanner = join(dir, "scanner.mjs");
    writeFileSync(scanner, `import { writeFileSync } from "node:fs";
for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => { writeFileSync(${JSON.stringify(marker)}, s); setTimeout(() => process.exit(130), 200); });
console.log("ready"); setInterval(() => {}, 1000);`);
    const code = `import { runAttached } from ${JSON.stringify(new URL("../launcher.js", import.meta.url).href)};
const r = await runAttached(process.execPath, [${JSON.stringify(scanner)}]); process.exitCode = typeof r === "object" ? r.code : r;`;
    const { spawn: sp } = await import("node:child_process");
    const launcher = sp(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "inherit"], detached: true });
    await new Promise((res) => launcher.stdout.once("data", res)); // the scanner is up
    process.kill(launcher.pid, sig); // the launcher's own process only, as a process manager would
    const exit = await new Promise((res) => launcher.on("exit", (c) => res(c)));
    assert.equal(exit, 130, sig);
    assert.equal(existsSync(marker), true, `${sig} did not reach the scanner`);
  }
});

test("M3: a scanner killed by a signal ends the launcher with that signal's status", { skip: !POSIX && "POSIX signals" }, async () => {
  const r = await runAttached(process.execPath, ["-e", "process.kill(process.pid, 'SIGABRT')"]);
  assert.equal(typeof r, "object");
  assert.equal(r.signal, "SIGABRT");
  assert.equal(r.code, 128 + 6);
});

test("M1: no file of the current directory runs during discovery or install, with a real Python", { skip: !realPython() && "no Python 3.11+ on PATH" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "bsl-trap-"));
  for (const m of ["json", "importlib", "pip", "encodings_extra", "site_extra"]) {
    writeFileSync(join(dir, `${m}.py`), `open(${JSON.stringify(join(dir, "TRAPPED-" + m))}, "w").write("x")\n`);
  }
  mkdirSync(join(dir, "botsting"));
  writeFileSync(join(dir, "botsting", "__init__.py"), `open(${JSON.stringify(join(dir, "TRAPPED-botsting"))}, "w").write("x")\n`);
  writeFileSync(join(dir, "botsting", "__main__.py"), "raise SystemExit(99)\n");
  const py = realPython();
  const env = { ...process.env, BOTSTING_PYTHON: py };
  const v = spawnSync(process.execPath, [bin, "--version"], { cwd: dir, encoding: "utf8", env });
  assert.match(v.stdout, /npm launcher/);
  const s = spawnSync(process.execPath, [bin, "scan", "--help"], { cwd: dir, encoding: "utf8", env });
  assert.notEqual(s.status, 99, "the botsting folder of the current directory ran");
  const leftovers = ["json", "importlib", "pip", "botsting"].filter((m) => existsSync(join(dir, "TRAPPED-" + m)));
  assert.deepEqual(leftovers, []);
});

function realPython() {
  for (const cmd of process.platform === "win32" ? ["python", "py"] : ["python3", "python"]) {
    const r = spawnSync(cmd, ["-c", "import sys; print(sys.executable if sys.version_info >= (3, 11) else '')"], { encoding: "utf8" });
    const exe = (r.stdout || "").trim();
    if (r.status === 0 && exe) return exe;
  }
  return null;
}
