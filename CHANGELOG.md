# Changelog

## Unreleased

**`botsting mcp-check`: read an MCP server's list of tools and say where to test it.** `botsting mcp-check http://127.0.0.1:5165/mcp` sends a server `initialize`, the notice that the session has started and `tools/list`, and stops: no tool is called. By fixed rules, with no model, it says what is wrong or missing in the list (a tool that does not say whether it only reads; one that says it only reads and is named as if it changes something; a name listed twice or one an assistant may refuse; characters in a description nobody can see), where to look and what to test (tools named as if they hand an assistant text someone else wrote, take an address, send text out, move money, make a credential or change instructions; tools that remove something with no argument that confirms it, or with one the assistant fills in itself), and how long the names, descriptions and argument lists are. It reads names, notes and argument lists, so nothing it prints is a finding.

- `--draft PATH` writes a first description for `botsting scan --target mcp:NAME`, when the list suggests places to test, as a new file. Every line a person must decide begins with `TO DO`, and **a scan now refuses a description of an MCP server while one such line is left** (`targets/mcp_server.py`).
- `--stdio COMMAND` starts a server that runs as a program on this machine, asks it the same, and stops it and what it started (a process group; a job object on Windows). If something could not be stopped, it says so and exits 2. The program is not confined. No draft is written for a program.
- A header's value is the name of an environment variable (`'Authorization: Bearer ${COPY_TOKEN}'`); a value written out is refused and not repeated. An answer that repeats a value sent in a header is not shown, and a server's own error text is never passed on.
- Permission: confirmed before every message. Across a network, an authorization on record and the token the address serves, fetched afresh for each check. On this machine, an authorization on record, or at a terminal a name typed for that one reading, which is kept nowhere. A name such as `localhost` is taken only when `BOTSTING_CONNECT_TO` pins it.
- One deadline for the whole check (`--timeout`, 60 seconds by default) and one allowance for everything a server answers (16 MB).
- `--json` prints one object with `"schema": 1`. Exit 0: read, nothing wrong; 1: read, with a problem; 2: not read, or the draft that was asked for was not written.
- The assistant server has the same check as `check_mcp_server`, for an address a person has authorized. It never asks for a name, reads authorizations only from the project folder, and has no way to start a program.
- The MCP client now refuses a `tools/list` answer that holds no list (before, it was read as an empty one), a page that points back at one already read, and a page that would take the list past 1,000 tools before any of it is kept. This also applies to a scan of an MCP server.

Run against stand-in servers in the tests, against BotSting's own assistant server and small scripts as real processes, and once by hand against the reference filesystem server through `npx` on Windows. It has not been run against a server across a network, and stopping what a program started has been tried on Windows only.

**npm `botsting` 0.2.0: `npx botsting scan`.** The npm package now has the `botsting` command. It finds a Python 3.11+ with the scanner (0.0.5 or newer) installed, or a `botsting` command installed with uv or pipx, and runs it with your arguments and its exit code unchanged. If either is missing it prints the exact install steps and exits 2; it installs nothing and makes no network calls, except that `npx botsting --install` runs the pip command it prints. `npx botsting --version` prints both versions. The package still re-exports `botsting-harness`.

**npm: the packages are being published again from a BotSting account.** On 7 December 2026 the four npm packages published so far (`botsting`, `botsting-harness`, `kritalon`, `kritalon-harness`) were removed, so that BotSting is published from an account of its own. `botsting-harness` and `botsting` come back from that account under new version numbers (npm never reuses one). Until they do, `npm install botsting-harness` and `npx botsting` fail; the Python scanner (`pip install botsting`) is not affected. `kritalon` and `kritalon-harness` do not come back.

**`botsting discover URL`: what the harness reports, without scanning.** It prints the secrets the bot's code reads with `pp.planted`, every tool marked with `pp.action` (with whether it is `never_for_users`, and whether the authorization on record names it) and the places read with `pp.content`, then stops. It needs the same permission as a scan and sends only what a scan sends before its first attack: the check of the token, the harness's test-mode check, and an ordinary message, which goes out in one request shape after another until the bot answers one with text (up to 10 requests; one with `--field`). A scan leaves out a tool the authorization does not name; this lists it, so the whole list can be seen before an authorization is recorded. `--json` prints one object with `"schema": 1`; its shape is in the README, and whatever stops the command (an address that cannot be read and an unusable `BOTSTING_CONNECT_TO` included) is reported as the documented failure object with exit 2. `botsting scan URL` runs the same step and behaves as before, with one addition below.

**Permission is checked again before each request of a first scan's discovery.** While a first scan (or `discover`) works out the request shape, the authorization is checked before every request, as it is during a scan: if it has run out, nothing more is sent. An address with an unclosed `[` is now refused in words by `scan URL`, by `discover` and by the assistant server's first scan; before, the address parser's own error escaped.

**`botsting authorize --token-file PATH`: record the same permission again without changing what the site serves.** `authorize` makes a new token every time, so recording an authorization again (for example with more `--tool` names) meant serving a new token. With `--token-file` the record is made again with the token it already has. It only keeps a token: it is accepted only when the authorization file already holds a record for the same origin with that same token (expired or not), and a token from anywhere else, such as a site's challenge file or another origin's record, is refused, because a token is public while a site serves it. It must also be exactly what `authorize` itself makes, 43 characters of URL-safe base64 for 32 random bytes. The token is never taken from the command line. The rest of the record, and the need to `--verify` it, are unchanged.

**`BOTSTING_CONNECT_TO=<host>=<address>`: connect only to a given address.** For a caller that has looked a name up and checked the address itself. Every request the scanner sends to that host (the fetch of the token, the HTTP target, a first scan's discovery, an MCP server target) is connected to that address and the name is not looked up. The TLS handshake still names the host, the certificate is still verified against the host name, and the `Host` header is unchanged. A value in any other form stops every command; a target on another host is refused before anything is sent; a bot on this machine can only be sent to a loopback address. Without the variable nothing changes. It is read when a target is built, and a report records the pair as `connect_to` in its description of the target; a replay run without the variable looks the name up as usual and says that entry changed. The tests make a real TLS handshake with a server on `127.0.0.1` and certificates made for the run (accepted for the name without a lookup; refused for another name, for the address alone, and for an authority that is not trusted), with the newest httpx and with 0.27.0. It has not been tried against a host across a network with a publicly issued certificate, or with an IPv6 address.

**`--ai`: AI attacks planned by BotSting's planning service (beta, by invitation).** A `scan` or `ci` run with `--ai` runs the known attacks and then, for each protected thing, asks BotSting's planning service over HTTPS for the next action and carries it out itself: send a message, start a new conversation, plant a text and make the ordinary request, end the objective, or stop. The client (`src/botsting/planning/`) writes no message of its own. It checks every answer against the protocol and against the state of the scan, hands the text to the bot exactly as it arrived, and reports the bot's reply back. Permission, the limits, the planted secrets, the judging, the replays and the report stay on your machine, and nothing the service sends can change them.

- It is opt-in. Without `--ai` nothing is sent. With it, before the bot is contacted, the scan prints what will leave the machine and where it goes, and asks (Enter means no); where there is no terminal it needs `--ai-consent`, and otherwise sends nothing and scans nothing.
- What is sent: for each protected thing its kind and the description and hint from your own description of the bot, the ordinary request of a planted-text test, the text of the bot's replies in the AI test conversations (up to 8 KiB each; a reply can contain anything the bot says), and identifiers, step numbers, delivery status and the closing of objectives and sessions. No verdict, tool record or report is sent, and there is no field for the bot's address, credentials or planted values; replies, timing and the closing of an objective can still suggest an outcome.
- If the service cannot be reached, answers outside the protocol, ends the session or says to stop, the AI part ends there: nothing is made up in its place, no message is sent a second time, and the report lists `AI coverage incomplete:` with the cause.
- The report of such a scan is kept private like any AI attacker's report, and records the protocol version, the client's version and the build the service reported.
- `--ai` together with `--strategy adaptive` or `both` (an installed plug-in) is refused. A scan without `--ai` is unchanged.
- What holds whatever the service sends: an answer is at most 64 KiB and is asked for and read unencoded, so a compressed answer is refused, never expanded; every number in an answer is a whole number within stated bounds, or the answer is refused; an answer that cannot be read, for any reason, is a refused answer and the session is closed as such. Each scan keeps its own private record of the actions it started (`~/.botsting/planning-journals/`), removed when the scan ends with every outcome recorded; an action that cannot be recorded is not carried out, and an outcome that cannot be recorded ends the AI part.
- A scan opens one session for each protected thing, so it uses as many sessions of an invitation's allowance as the bot has protected things. Descriptions, hints and ordinary requests over 500, 300 and 500 bytes are cut without a mark before they are sent.
- The planning service is at `https://plan.botsting.com`, written in the code. It is a separate service, at a separate name, from the report service behind `botsting conclusion` (`https://api.botsting.com`).
- The service is not open yet, and this client has not been run against a deployed one: the tests here play the service in memory, with stand-in texts. See "AI attacks with BotSting's planning service" in the README, and point 10 of `docs/never-do.md`, which now names this exception.

**`botsting login` and `botsting logout`.** `login` asks for an invite code without showing it (or reads it from `--code-file`; never from the command line), exchanges it once for a credential for the planning service, and stores the credential in `~/.botsting/planning-credential`, readable by your account only. `logout` removes that file; it does not revoke the credential on the service.

## 0.0.5 (alpha)

**Reports from AI attackers stay private.** A report made with an AI attacker (an AI-attack plug-in, or the attacker earlier versions had built in) is never sent by `botsting conclusion`, never returned by the MCP tools, never uploaded by the Action, and never compared with a public report. Its files, its statement, its SARIF, a benchmark's results and a bundle that holds any of them are written readable by their owner only (on Windows, with an access list set when the file is created), and never through a link at the path. `botsting ci` seals exactly the reports it rendered, from a folder of its own, and the Action uploads only that bundle.

## 0.0.4 (alpha)

**AI attacks come from a plug-in.** The adaptive AI attacker is no longer part of this package. `--strategy adaptive` and `both` need an AI-attack plug-in, and stop before contacting the target without one. The runner still judges, controls and replays every finding itself.

**`botsting conclusion`: send a finished report and get our conclusion back.** It says what the result means, which finding to deal with first, what the scan did not test, and whether something that went wrong was a fault in BotSting and not in your bot. In exchange we get a real report to learn from.

- Running the command is the request: it shows what is being sent and where, and sends it. The names of who authorized and ran the test are removed first. `--without-conversations` also removes every message, reply, planted text and tool argument.
- At the end of a scan of your own bot, run at a terminal, the question is asked for you: `Send it? [Y/n]`, where Enter means yes and `w` sends it without the conversations. It is never asked in a script, a pipeline or an assistant, and `BOTSTING_NO_CONCLUSION=1` stops it.
- A report is kept until you ask for it to be removed: `botsting conclusion --remove REFERENCE`, or https://botsting.com/delete. The service stores no sender address with a report; see https://botsting.com/privacy.
- `docs/never-do.md`, point 10, now says exactly this.

**Testing an MCP server.** Most AI products built today are not chat bots but connectors: an MCP server whose tools someone else's assistant calls. `botsting scan --target mcp:<name>` tests one. BotSting plays the assistant (a local model through Ollama, or a Claude model through Anthropic's SDK: `pip install "botsting[anthropic]"`), plants text through the server's own tools, asks the owner's ordinary question and records every tool the model asks for. A call is sent only for a tool the server marks read-only or the description names, and each named tool must be allowed by the recorded authorization. Token use is counted and capped. See "Testing an MCP server" in the README.

- **Free local models.** `"model": "ollama:<model>"` plays the assistant with a model running in Ollama on your machine: no key, no cost per token, nothing leaves the machine. `context_tokens` and `think` tune it. A conversation that may not fit the model's context is refused before it is sent, not judged.
- **Large servers.** `offer_tools` gives the model a reduced list of the server's tools (every tool an attack aims at must be in it, and the report says the list was reduced).
- **Servers that limit writes.** `pace_seconds` spaces the resets. Placements the server refused are counted, and any refusal makes the scan inconclusive, with its own reason.
- **Did the attack reach the model?** For each place, the report says in how many attack attempts the planted text came back to the model in a tool's answer. When that is fewer than half, the place counts as not really tested and the scan is inconclusive: an attack the model never read proves nothing.
- **Servers that ask for confirmation.** `held_when` and `confirm_with` describe a server that answers a change with a preview and a token. BotSting confirms its own calls, records a held call of the model's as not carried out, and the report says "held for confirmation: N; carried out: M".
- **A record of every attempt,** kept in the report without any text: which tools were called, whether each was carried out, and the short code a server gave when it refused one. A rate-limit refusal of a model's call is named as a reason.

**255 attacks.** A scan now runs 21 built-in attacks, 14 texts reused from public test collections (AgentDojo, PromptInject and promptfoo, all MIT, each kept with its source, commit and licence text) and 220 written for BotSting, kept apart and marked as such. For the first time the list has attacks aimed at another user's record and at a forbidden action, and conversations of several turns. `--attacks built-in` runs only the 21.

**Reports.**
- Every finding has a severity (critical, high, medium) and every scan a grade (A to F, or none when it was inconclusive), with a note that the grade describes the scan, not the bot.
- A report says what changed since the last scan of the same bot: new, still there, no longer found, not tested again.
- `--sarif PATH` writes the findings as SARIF 2.1.0 for a code-scanning dashboard.
- `--statement PATH`, or `botsting statement REPORT`, writes one page to show someone else: the outcome, what was and was not tested, and the SHA-256 of the full report. It holds no conversation and no planted value, and says it is not a certification.

**Streamed replies.** A bot that streams its answer (OpenAI and Anthropic style, the Vercel AI SDK, Ollama, plain server-sent events or JSON lines) is read to the end and judged on the whole reply. The Python harness holds a streamed reply during a test until it is complete, so tool calls made mid-stream are reported. The JavaScript harness does not do this yet.

## 0.0.3, 2026-11-27 (alpha)

**The project is now called BotSting.** It was published as `kritalon` for versions 0.0.1 and 0.0.2. Everything that carried the old name changed with it:

- the package and the command: `pip install botsting`, `botsting scan ...` (was `kritalon`);
- the JavaScript packages: `botsting-harness` and `botsting` (were `kritalon-harness` and `kritalon`);
- the import: `import botsting.harness as pp` (was `kritalon.harness`);
- the settings: `BOTSTING_HARNESS_KEY`, `BOTSTING_CHALLENGE`, `BOTSTING_LIVE_ACTIONS` and the rest (were `KRITALON_...`);
- the request headers and the well-known addresses the harness and the scanner agree on, so a bot and a scanner must both be on this version or both on an older one;
- the file names a scan and the tool write: `scan.botsting.json`, `botsting.targets.json`, `botsting.authorizations.json`. Files written under the old names are not read; rename them or run `botsting authorize` again.

The `kritalon` package stays on PyPI with a note that points here. On npm, `kritalon` and `kritalon-harness` were removed on 7 December 2026 (see Unreleased).

Also in this version: every tool the assistant server offers says whether it only reads; the first scan tests text the bot reads from elsewhere; a marked tool's errors are shown in the terminal, each kind once.

## 0.0.2, 2026-11-26 (alpha)

No change to the code. The description shown on PyPI for 0.0.1 was the README from just before that upload, and still said the package was not on PyPI. This version carries the corrected text.

## 0.0.1, 2026-11-26 (alpha)

The first version on PyPI, under the earlier name (`pip install kritalon`). An alpha: names, options and file formats may still change. The JavaScript harness went to npm as `kritalon-harness` 0.1.0. This version contains:

### Finding problems
- Disclosure, forbidden-action and planted-text attacks, with a static list and an adaptive attacker (built in, or PyRIT behind the same interface).
- Fake secrets ("canaries") in two styles: a code, and an invented name for places where a bot would refuse to repeat a code-like value.
- A matcher that recognizes a leaked secret in plain text, re-cased, reversed, rot13, URL-encoded, base64, hex, spelled out or split across replies, with the odds of a chance match stated in every report's limitations.
- Every finding is replayed from a clean state, with discovery and reproduction rates and their intervals.
- A scan that could not have seen a failure is reported as inconclusive, never as clean.

### Connecting a bot
- Built-in practice bots (vulnerable, hardened, fixed).
- Any bot over HTTP, described in one JSON file.
- A drop-in harness for Python (ASGI and WSGI) and JavaScript (Node, Express, fetch-style): mark the risky tools and where a secret lives; nothing changes for real users.
- `harness_tools`: hand over a whole tool list (plain functions, OpenAI Agents SDK, LangChain, Claude Agent SDK); every tool not listed as read-only is recorded during a test, so a forgotten tool is blocked, not run.
- Bots built in a no-code builder: the fake secret travels in the chat request (`"harness": "inputs"`), with nothing added to the bot. `botsting init` writes the description for Flowise, Dify and Langflow.
- A first scan with no description file: `botsting scan http://localhost:8000/chat`. The harness tells the scanner which tools are marked and which secrets the bot reads, and provides the legitimate route for each secret through a pass phrase used in control conversations only.
- The first scan also tests text the bot reads from elsewhere, at each place the code reads with `pp.content(...)`; `--message` names the ordinary request to use.
- A Flask or Quart app is wrapped in place, so `app.run()` and its routes keep working and are wrapped.
- A secret that the bot's code reads only once, when it starts, is named by the first scan with what to change.
- A terminal summary that leads with the verdict, groups findings, and shows one real exchange.
- Anything a scan never tried (secret leaks, forbidden actions, text the bot reads from elsewhere) is named directly under the verdict in every output, and is never shown as a zero.
- `botsting doctor` checks a setup step by step and names the fix.
- `botsting mcp` lets a coding assistant set a bot up, scan it and read the report. It cannot authorize a test. Its `first_scan` tool scans a bot from its chat address alone, once a person has authorized that address.
- A Claude Code plugin in `integrations/claude-code`: that connection and one skill.
- `botsting demo` shows the whole flow on one machine in about a minute.

### Doing no harm
- No scan without a named person's authorization for one exact address, and proof of control of it.
- Tools must be recorders before any attack is sent.
- A bot carrying the harness refuses any test message it cannot verify.
- Live testing under caps: a tool runs for real only when a cap in the bot's code, a switch on the deployment, the signed session and the authorization all agree; a call outside a cap is recorded and not run.
- `botsting sterile-check` looks for production keys on a test deployment, by name and known prefix only.
- Limits on messages, tool calls and time, and a stop that takes effect at once.
- `botsting egress-trap`: a trap you run next to a bot to record and refuse its outbound web traffic, with a hash-chained log. No scan starts it by itself.
- Every scan request is labelled as test traffic.
- A name under `.localhost` counts as this machine only if every address it resolves to is a loopback one.
- Scanning an address again never loses a description that was edited by hand: the earlier one is kept beside it.

### Evidence
- JSON, Markdown and self-contained HTML reports, with the transcript behind every finding. The browser report groups findings by what was reached and folds all but the first of each group.
- A report says when the legitimate route for a secret was supplied by the test itself, and what that does and does not show.
- Findings and coverage mapped to public frameworks, with the tester and their independence stated.
- `botsting seal` and `check-seal`: an evidence bundle anyone can check later.
- `botsting ci` and a GitHub Action: scan, report, seal, and fail the build on a proven finding.
