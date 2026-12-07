// A stand-in for a Python interpreter, run as `node fake-python.mjs ...`. FAKE_PY_VERSION and
// FAKE_BOTSTING say what it reports to the two probe steps; for `-P -m botsting ...` it prints its
// arguments as JSON and exits with FAKE_EXIT. It does not run the probe code (a real interpreter does:
// see the real-Python test).
const a = process.argv.slice(2);
const c = a.indexOf("-c");
if (c >= 0) {
  if (process.env.FAKE_PY_FAIL) process.exit(9009);
  if (a.includes("-P")) {
    console.log("BOTSTING-PROBE " + JSON.stringify({ botsting: process.env.FAKE_BOTSTING || null, exe: process.env.FAKE_EXE ?? null }));
  } else {
    console.log("BOTSTING-PY " + (process.env.FAKE_PY_VERSION || "3.12.1").split(".").join(" "));
  }
  process.exit(0);
}
console.log("FAKE-RUN " + JSON.stringify(a));
process.exit(Number(process.env.FAKE_EXIT || 0));
