#!/usr/bin/env node
// `npx botsting scan ...`: see ../launcher.js.
import { main } from "../launcher.js";

const result = await main();
if (typeof result === "object" && result !== null) {
  // The scanner ended by a signal: end the same way, so the shell sees what it would have seen.
  process.exitCode = result.code;
  try {
    process.kill(process.pid, result.signal);
  } catch {
    // a signal this platform cannot send to itself: the exit code says it
  }
} else {
  process.exitCode = result;
}
