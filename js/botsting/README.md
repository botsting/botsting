# botsting (JavaScript)

BotSting tests AI assistants, agents and their tools the way an attacker would, and reports only what it can prove. This package gives JavaScript projects the `botsting` command:

```
npx botsting scan --target toy:vulnerable      # a practice bot, to see a result in a minute
npx botsting scan --help                       # every option
```

## What `npx botsting` does

The scanner is the Python package [`botsting`](https://pypi.org/project/botsting/). This command finds it and runs it, passing your arguments and its exit code through unchanged (`scan`: 0 nothing verified, 1 violations verified, 2 inconclusive or a usage error).

It looks for, in order: the Python of an active virtual environment; then `python`, `py -3` and `python3` on Windows, or `python3` and `python` elsewhere; then a `botsting` program on your PATH (from `uv tool install botsting` or `pipx install botsting`; npm's own `botsting` and other npm shims are skipped, and on Windows only `botsting.exe` counts). It needs Python 3.11 or newer and scanner 0.0.5 or newer, a final release (a pre-release such as 0.0.5rc1 is not accepted). Set `BOTSTING_PYTHON` to the path of a Python to use only that one.

No file of the folder you run it in is ever run in place of Python's own modules or the scanner: the first check imports nothing that could come from there, and every later Python call is made with `-P`.

Stopping a scan: SIGINT, SIGTERM and SIGHUP sent to the launcher are passed on to the scanner, and the launcher waits for it to end. A Ctrl-C typed in a terminal on Linux or macOS reaches the scanner directly as well, so it may see it twice; on Windows the console delivers Ctrl-C to the scanner itself. If the scanner ends by a signal, so does the launcher.

If Python or the scanner is missing or too old, it prints the exact steps to install it and exits 2. It never installs anything by itself and makes no network calls. To have it run the pip command it printed, ask for that explicitly:

```
npx botsting --install
```

```
npx botsting --version     # the launcher's version and the scanner's
```

## The harness

The package also re-exports [`botsting-harness`](https://www.npmjs.com/package/botsting-harness), the test harness for JavaScript bots (Node, Express, fetch-style handlers):

```js
import * as pp from "botsting"; // the same as: import * as pp from "botsting-harness"
```

Documentation and source: https://github.com/botsting/botsting
