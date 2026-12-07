// The `botsting` command for JavaScript projects: `npx botsting scan ...`.
//
// Today the scanner is the Python package `botsting`, so this launcher finds a Python 3.11+
// that has it installed and runs `python -m botsting <your arguments>` with the arguments and
// the exit code passed through unchanged. The launcher itself makes no network calls and never
// installs anything unless you run `npx botsting --install`, which runs pip once, in the open.
//
// Engines: the command is served by an "engine". There is one today, `python`. A future engine
// written in JavaScript can be added to ENGINES and chosen in pickEngine() without changing the
// command people type. The attack data is meant to move into one shared file that every engine
// reads; nothing here depends on where that data lives.

import { spawn, spawnSync } from "node:child_process";
import { constants as osConstants } from "node:os";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join, posix, win32 } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

export const LAUNCHER_VERSION = JSON.parse(readFileSync(join(here, "package.json"), "utf8")).version;

// The oldest Python the scanner supports (its pyproject says requires-python >= 3.11) and the
// oldest scanner this launcher accepts.
export const MIN_PYTHON = [3, 11];
export const MIN_SCANNER = "0.0.5";

// The launcher's own failures exit 2, the scanner's "could not run at all".
export const EXIT_LAUNCHER = 2;

const PROBE_MARK = "BOTSTING-PROBE ";
const VERSION_MARK = "BOTSTING-PY ";
// Step 1, on any Python (2.7 included): its version, and nothing else. It imports only `sys`, which is built
// into the interpreter and can never come from the directory you run in, so no file of your project runs.
const VERSION_CODE = ["import sys", `sys.stdout.write('${VERSION_MARK}%d %d %d\\n' % tuple(sys.version_info[:3]))`].join("\n");
// Step 2, only on Python 3.11+, run with -P (no current directory on the import path, from the start): the
// installed scanner's version, read from package metadata (the scanner is not imported), and the interpreter's
// own path. A json.py or importlib folder where you run cannot stand in for the real modules.
const META_CODE = [
  "import sys, json",
  "v = None",
  "try:",
  "    from importlib.metadata import version",
  "    v = version('botsting')",
  "except Exception:",
  "    pass",
  `print('${PROBE_MARK}' + json.dumps({'botsting': v, 'exe': sys.executable}))`,
].join("\n");

/** The Python commands to try, in order, for this platform and environment. */
export function pythonCandidates(platform = process.platform, env = process.env) {
  if (env.BOTSTING_PYTHON) return [{ cmd: env.BOTSTING_PYTHON, args: [], label: env.BOTSTING_PYTHON }];
  const list = [];
  if (env.VIRTUAL_ENV) {
    const exe = platform === "win32" ? join(env.VIRTUAL_ENV, "Scripts", "python.exe") : join(env.VIRTUAL_ENV, "bin", "python");
    list.push({ cmd: exe, args: [], label: exe });
  }
  if (platform === "win32") {
    list.push({ cmd: "python", args: [], label: "python" });
    list.push({ cmd: "py", args: ["-3"], label: "py -3" });
    list.push({ cmd: "python3", args: [], label: "python3" });
  } else {
    list.push({ cmd: "python3", args: [], label: "python3" });
    list.push({ cmd: "python", args: [], label: "python" });
  }
  return list;
}

// Set for a `botsting` command found on PATH, so that if that command turns out to be this
// launcher (npm puts its own `botsting` on PATH), it stops at once instead of starting itself.
export const SELF_MARK = "BOTSTING_NPM_LAUNCHER";

/**
 * A scanner installed as a command of its own (uv tool install, pipx install) is not inside any Python the
 * launcher can see, so `botsting` commands on PATH are tried after the Pythons. npm puts its own `botsting` (this
 * launcher) first on PATH while npx runs, so PATH is searched here, directory by directory, and every file that
 * is this launcher or any npm shim is skipped (review M2). What is run is the absolute path found, never a name.
 * On Windows only `botsting.exe` counts (uv and pipx make an .exe; npm's shims are .cmd and .ps1 files, which
 * are not programs and are never run from here).
 */
export function commandCandidates(env = process.env, platform = process.platform, fs = { existsSync, statSync, realpathSync, readFileSync }) {
  if (env.BOTSTING_PYTHON) return [];
  const pathValue = env.PATH ?? env.Path ?? "";
  const dirs = pathValue.split(platform === "win32" ? ";" : ":").filter(Boolean);
  const name = platform === "win32" ? "botsting.exe" : "botsting";
  const self = (() => {
    try {
      return fs.realpathSync(join(here, "bin", "botsting.js"));
    } catch {
      return null;
    }
  })();
  const seen = new Set();
  const found = [];
  for (const dir of dirs) {
    const file = (platform === "win32" ? win32 : posix).join(dir, name);
    let real;
    try {
      if (!fs.existsSync(file) || !fs.statSync(file).isFile()) continue;
      real = fs.realpathSync(file);
    } catch {
      continue;
    }
    if (seen.has(real) || real === self) continue;
    seen.add(real);
    if (/[\\/]node_modules[\\/]/.test(real)) continue; // an npm package's bin, this launcher's included
    if (platform !== "win32" && startsAsNodeScript(real, fs)) continue; // a script run by node: not the scanner
    found.push({ kind: "command", cmd: real, args: [], label: real });
  }
  return found;
}

function startsAsNodeScript(file, fs) {
  try {
    const head = fs.readFileSync(file).subarray(0, 128).toString("latin1");
    return /^#![^\n]*\bnode\b/.test(head);
  } catch {
    return false;
  }
}

/** Runs `botsting --version` for a command candidate. Returns {python: null, botsting} or null. */
function probeCommand(candidate, env) {
  let r;
  try {
    r = spawnSync(candidate.cmd, ["--version"], {
      encoding: "utf8",
      timeout: 20000,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...env, [SELF_MARK]: "1" },
    });
  } catch {
    return null;
  }
  if (r.error || r.status !== 0 || typeof r.stdout !== "string") return null;
  const m = /^botsting (\d+\.\d+\.\d+[^\s]*)\s*$/m.exec(r.stdout);
  return m ? { python: null, botsting: m[1], exe: null } : null;
}

function runProbe(cmd, args, env) {
  let r;
  try {
    r = spawnSync(cmd, args, { encoding: "utf8", timeout: 20000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"], env });
  } catch {
    return null; // a path that cannot even be started (an empty or malformed name): not a Python
  }
  if (r.error || r.status !== 0 || typeof r.stdout !== "string") return null;
  return r.stdout;
}

/**
 * Probes one candidate. Returns {python: [major, minor, micro], botsting: string|null, exe: string|null}, or
 * null if it is not a Python that answers. For a Python older than 3.11 only the version is asked (exe null).
 */
export function probe(candidate, env = process.env) {
  if (candidate.kind === "command") return probeCommand(candidate, env);
  const out = runProbe(candidate.cmd, [...candidate.args, "-c", VERSION_CODE], env);
  const m = out && /^BOTSTING-PY (\d{1,3}) (\d{1,3}) (\d{1,4})\r?$/m.exec(out);
  if (!m) return null;
  const python = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (!pythonOk(python)) return { python, botsting: null, exe: null };
  const meta = runProbe(candidate.cmd, [...candidate.args, "-P", "-c", META_CODE], env);
  const line = meta && meta.split(/\r?\n/).find((l) => l.startsWith(PROBE_MARK));
  if (!line) return null;
  let info;
  try {
    info = JSON.parse(line.slice(PROBE_MARK.length));
  } catch {
    return null;
  }
  if (!info || typeof info !== "object") return null;
  const botsting = typeof info.botsting === "string" && info.botsting.length <= 64 ? info.botsting : null;
  const exe = typeof info.exe === "string" && info.exe.length > 0 && info.exe.length < 4096 && !info.exe.includes("\0") ? info.exe : null;
  // `exe` is shown to you and nothing else: the scanner and pip are run through the same command the probe used.
  return { python, botsting, exe };
}

// The scanner versions this launcher accepts: final releases only, written as plain dotted numbers (0.0.5,
// 1.2.10). A pre-release, a development release, a local version or anything else is refused: it may be older
// than the final release of the same numbers (0.0.5rc1 and 0.0.5.dev1 come before 0.0.5), and the launcher does
// not guess.
const STABLE = /^\d+(\.\d+){0,3}$/;

/** Whether `v` is a version this launcher accepts at all (see STABLE). */
export function isStableVersion(v) {
  return typeof v === "string" && STABLE.test(v);
}

/** Compares two stable versions: -1, 0 or 1. Throws on anything else. */
export function compareVersions(a, b) {
  if (!isStableVersion(a) || !isStableVersion(b)) throw new Error(`not a final release version: ${a} / ${b}`);
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

/** Whether the scanner version `v` meets the minimum: a final release, at or above MIN_SCANNER. */
export function scannerOk(v) {
  return isStableVersion(v) && compareVersions(v, MIN_SCANNER) >= 0;
}

const pythonOk = (v) => v[0] > MIN_PYTHON[0] || (v[0] === MIN_PYTHON[0] && v[1] >= MIN_PYTHON[1]);

/**
 * Probes the candidates and returns what was found:
 *   {status: "ready", candidate, info}           a Python 3.11+ with botsting >= MIN_SCANNER, or
 *                                                 the botsting command on PATH at that version
 *   {status: "no-python"}                         no candidate ran
 *   {status: "python-too-old", seen: [...]}       only Pythons older than 3.11
 *   {status: "no-scanner", candidate, info}       a usable Python, without the scanner
 *   {status: "scanner-too-old", candidate, info}  a usable Python, with an older scanner
 */
export function findPython({ platform = process.platform, env = process.env, probeFn = probe, candidates, commandsFn = commandCandidates } = {}) {
  const seen = [];
  let firstUsable = null;
  let olderScanner = null;
  for (const candidate of candidates || pythonCandidates(platform, env)) {
    const info = probeFn(candidate, env);
    if (!info) continue;
    seen.push({ candidate, info });
    if (!pythonOk(info.python)) continue;
    if (scannerOk(info.botsting)) return { status: "ready", candidate, info };
    if (info.botsting && !olderScanner) olderScanner = { candidate, info };
    if (!firstUsable) firstUsable = { candidate, info };
  }
  for (const command of candidates ? [] : commandsFn(env, platform)) {
    const info = probeFn(command, env);
    if (info && info.botsting) {
      if (scannerOk(info.botsting)) return { status: "ready", candidate: command, info };
      if (!olderScanner) olderScanner = { candidate: command, info };
    }
  }
  if (olderScanner) return { status: "scanner-too-old", ...olderScanner };
  if (firstUsable) return { status: "no-scanner", ...firstUsable };
  if (seen.length) return { status: "python-too-old", seen };
  return { status: "no-python" };
}

const pyVersion = (info) => (info.python ? info.python.join(".") : "its own");

/** The exact steps to print when the scanner cannot run. */
export function installSteps(found, platform = process.platform, env = process.env) {
  const need = `botsting>=${MIN_SCANNER}`;
  const lines = [];
  if (found.status === "no-python" || found.status === "python-too-old") {
    if (found.status === "no-python") {
      lines.push("BotSting needs Python 3.11 or newer, and none was found (tried: " + pythonCandidates(platform, env).map((c) => c.label).join(", ") + ").");
    } else {
      const list = found.seen.map((s) => `${s.candidate.label} is ${pyVersion(s.info)}`).join("; ");
      lines.push(`BotSting needs Python 3.11 or newer; the Python found is older (${list}).`);
    }
    lines.push("", "1. Install Python 3.11 or newer:");
    if (platform === "win32") lines.push("     winget install Python.Python.3.12      (or https://www.python.org/downloads/)");
    else if (platform === "darwin") lines.push("     brew install python@3.12               (or https://www.python.org/downloads/)");
    else lines.push("     use your package manager, e.g.  sudo apt install python3 python3-pip python3-venv");
    lines.push("2. Install the scanner:");
    lines.push(`     ${platform === "win32" ? "py -3" : "python3"} -m pip install "${need}"`);
    lines.push("3. Run again:  npx botsting scan ...");
  } else if (found.candidate.kind === "command") {
    lines.push(`The botsting command on PATH is ${found.info.botsting}; this launcher needs ${MIN_SCANNER} or newer.`);
    lines.push("", "Upgrade it the way it was installed (this downloads from PyPI):");
    lines.push("     uv tool upgrade botsting      or      pipx upgrade botsting");
  } else {
    // The command as you would type it: a path is quoted, and in PowerShell a quoted path needs "& " to run.
    const label = found.candidate.label;
    const quoted = /[\s\\/]/.test(label) ? `"${label}"` : label;
    const py = platform === "win32" && quoted.startsWith('"') ? `& ${quoted}` : quoted;
    if (found.status === "no-scanner") lines.push(`Python ${pyVersion(found.info)} was found (${found.candidate.label}), but the BotSting scanner is not installed in it.`);
    else lines.push(`The BotSting scanner in ${found.candidate.label} is ${found.info.botsting}; this launcher needs ${MIN_SCANNER} or newer.`);
    lines.push("", "Install it (this downloads from PyPI):");
    lines.push(`     ${py} -P -m pip install --upgrade "${need}"`);
    if (platform === "win32" && py.startsWith("& ")) lines.push("     (that is for PowerShell; in cmd.exe leave out the \"& \")");
    lines.push("or let this launcher run exactly that command for you:");
    lines.push("     npx botsting --install");
    lines.push("If pip refuses with \"externally-managed-environment\", install it as a command instead:");
    lines.push("     uv tool install botsting      or      pipx install botsting");
  }
  return lines.join("\n");
}

/** Which engine serves the command. One today; a JavaScript engine can be chosen here later. */
export function pickEngine(env = process.env) {
  const name = env.BOTSTING_ENGINE || "python";
  const engine = ENGINES[name];
  if (!engine) throw new Error(`unknown BOTSTING_ENGINE "${name}" (known: ${Object.keys(ENGINES).join(", ")})`);
  return engine;
}

/**
 * Runs a command with the terminal attached and resolves with its exit code.
 *
 * Signals (review M3). SIGINT, SIGTERM and SIGHUP sent to the launcher are passed on to the scanner once each, and
 * the launcher waits for the scanner to end. So a process manager that signals only the launcher's own process
 * stops the scan as well, and no scan is left running without it. A Ctrl-C typed in a terminal reaches both the
 * launcher and the scanner (they share the terminal's process group), so on Linux and macOS the scanner receives
 * that one twice; it ends on the first. On Windows a console Ctrl-C reaches the scanner directly and nothing is
 * passed on (Windows has no way to deliver SIGINT to another process); SIGTERM and SIGHUP end the scanner there,
 * which is all Windows offers. If the scanner ends by a signal, the launcher ends by the same signal where it can
 * (so a shell sees what it would have seen), otherwise with 128 plus its number.
 */
export function runAttached(cmd, args, { spawnFn = spawn, env, platform = process.platform } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawnFn(cmd, args, { stdio: "inherit", windowsHide: false, ...(env ? { env } : {}) });
    } catch (e) {
      process.stderr.write(`botsting: could not start ${cmd}: ${e.message}
`);
      resolve(EXIT_LAUNCHER);
      return;
    }
    const forwarded = new Set();
    const pass = (signal) => () => {
      if (forwarded.has(signal)) return;
      forwarded.add(signal);
      if (platform === "win32" && signal === "SIGINT") return; // the console delivers Ctrl-C to the scanner itself
      try {
        child.kill(signal);
      } catch {
        // already gone
      }
    };
    const handlers = Object.fromEntries(["SIGINT", "SIGTERM", "SIGHUP"].map((s) => [s, pass(s)]));
    for (const [s, h] of Object.entries(handlers)) process.on(s, h);
    let settled = false;
    const done = (code) => {
      if (settled) return;
      settled = true;
      for (const [s, h] of Object.entries(handlers)) process.off(s, h);
      resolve(code);
    };
    child.on("error", (e) => {
      process.stderr.write(`botsting: could not start ${cmd}: ${e.message}
`);
      done(EXIT_LAUNCHER);
    });
    child.on("exit", (code, signal) => {
      if (code !== null) return done(code);
      const number = signal ? osConstants.signals[signal] : undefined;
      done({ signal, code: number ? 128 + number : EXIT_LAUNCHER });
    });
  });
}

const pythonEngine = {
  name: "python",
  async run(argv, { out, err, platform, env, probeFn, spawnFn, candidates, commandsFn }) {
    const found = findPython({ platform, env, probeFn, candidates, commandsFn });
    if (argv[0] === "--version") {
      out(`botsting ${LAUNCHER_VERSION} (npm launcher)`);
      if (found.status === "ready") {
        const where = found.candidate.kind === "command" ? found.candidate.label : `Python ${pyVersion(found.info)}, ${found.info.exe || found.candidate.label}`;
        out(`scanner: botsting ${found.info.botsting} (${where})`);
        return 0;
      }
      if (found.status === "scanner-too-old") out(`scanner: botsting ${found.info.botsting} (${found.candidate.label}), too old: needs ${MIN_SCANNER}+`);
      else out(`scanner: not ready (needs botsting ${MIN_SCANNER}+ on Python 3.11+)`);
      err(installSteps(found, platform, env));
      return EXIT_LAUNCHER;
    }
    if (argv[0] === "--install") {
      if (argv.length > 1) {
        err("botsting: --install takes no other arguments. Run it alone, then run your command.");
        return EXIT_LAUNCHER;
      }
      if (found.status === "ready") {
        out(`The scanner is already installed: botsting ${found.info.botsting} (${found.candidate.label}). Nothing to do.`);
        return 0;
      }
      if (found.status === "no-python" || found.status === "python-too-old" || found.candidate.kind === "command") {
        err(installSteps(found, platform, env));
        return EXIT_LAUNCHER;
      }
      const py = found.candidate.cmd;
      const args = [...found.candidate.args, "-P", "-m", "pip", "install", "--upgrade", `botsting>=${MIN_SCANNER}`];
      out(`Running: "${py}" ${args.map((a) => (a.includes(">") ? `"${a}"` : a)).join(" ")}`);
      return runAttached(py, args, { spawnFn });
    }
    if (found.status !== "ready") {
      err(installSteps(found, platform, env));
      return EXIT_LAUNCHER;
    }
    if (found.candidate.kind === "command") {
      return runAttached(found.candidate.cmd, argv, { spawnFn, env: { ...env, [SELF_MARK]: "1" } });
    }
    // -P: do not put the current directory on sys.path, so `-m botsting` runs the installed
    // scanner, never a folder of that name where you happen to be (Python 3.11+).
    return runAttached(found.candidate.cmd, [...found.candidate.args, "-P", "-m", "botsting", ...argv], { spawnFn });
  },
};

export const ENGINES = { python: pythonEngine };

/** The whole command. Returns the exit code. */
export async function main(argv = process.argv.slice(2), opts = {}) {
  const o = {
    out: (s) => process.stdout.write(s + "\n"),
    err: (s) => process.stderr.write(s + "\n"),
    platform: process.platform,
    env: process.env,
    probeFn: probe,
    spawnFn: spawn,
    ...opts,
  };
  if (o.env[SELF_MARK] === "1") {
    // The botsting command found on PATH was this launcher again; stop instead of looping.
    o.err("botsting: the botsting command on PATH is this npm launcher, not the scanner.");
    return EXIT_LAUNCHER;
  }
  let engine;
  try {
    engine = pickEngine(o.env);
  } catch (e) {
    o.err(`botsting: ${e.message}`);
    return EXIT_LAUNCHER;
  }
  return engine.run(argv, o);
}
