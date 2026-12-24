# Changelog

## 0.0.9 (alpha)

- `botsting conclusion --without-conversations` now also removes short quotes of the tested system that could stay in the report: the start of the bot's last reply after a failed check, the text of an error that the bot, an MCP server or the model behind it sent, and the id the bot gave a recorded tool call. The names of the tools that were called and short error codes stay. The report file on your own machine still holds them. All earlier versions leave them in, so please upgrade before you send a report without conversations.

## 0.0.8 (alpha)

- Preview editor settings offline with `botsting setup`. Export a standalone HTML report or a JSON snapshot, compare setup states, and use strict exit codes in CI.
- Show a reinstall hint when httpx is missing.

## 0.0.7 (alpha)

- Connect a project to Claude Code, Codex, Cursor or Antigravity with `botsting connect`. Preview changes with `--dry-run`.
- The assistant's `doctor` now includes the guide, description and permission checks. It replaces the separate `setup_guide`, `check_description` and `authorization_status` tools. Refresh your client after upgrading.
- The assistant can list available packs, summarize findings, suggest a fix and verify it against the recorded target. A person still controls authorization.
- MCP configurations now use the connector parser in the assistant. Local setup checks validate header variables and permission without contacting the server or model. Fixed invalid authorization examples in setup output and integration guides.

## 0.0.6 (alpha)

**`botsting.guard`: close what a scan of an MCP server found, in the server's own code.** Standard library only. `session.outside(text, source)` marks text someone else wrote, with a mark made for that call that a line inside cannot imitate. `await session.hold(tool, arguments, confirm_token, preview=..., ask=...)` makes a change wait for the person: their yes through the client when `ask` is given, otherwise a preview and a one-use `confirm_token` that expires after five minutes; after a session has read outside text, a token alone no longer carries a change out (a model can repeat a call itself). A value planted in each marked text trips the wire if it turns up whole in a later call's arguments: plainly or re-cased anywhere, and in the other forms BotSting's matcher reads within the first 16,000 characters, against the session's 100 most recent marked texts. A refusal is to be returned as an error result. The tests show it with BotSting's own scan: against a stand-in shop and an assistant that obeys planted text and repeats held calls, the change is carried out without the guard and turned down with it. It has not yet been used in a real server.

**The assistant server's `read_report` returns a summary, and report text only on request.** A report can include attack messages, planted texts, the bot's replies, tool arguments and error text that came from the bot. Returning the file put the returned text into the conversation of the coding assistant that asked for it.

- By default, for a scan report, `read_report` now returns a summary (`report_summary.py`) that prints BotSting's fixed wording, counts within bounds, filtered identifiers from the report (a finding's id of the form F and a number, when no other finding carries it; a name of a secret, a place or a tool, only when it is one short word of letters, digits and `. _ : -`, with a made-up label otherwise) and the report's place, version and finish time when they have the expected form. An attack's technique and title come from BotSting's own list of attacks, by the attack's id, never from the report. Errors are counted, the reasons a scan gives for what it could not test are counted, an early stop is only signalled, and details are left out. It lists up to eight findings in each of the first twenty groups (one group for each protected thing), counts the further findings of each listed group, and counts the groups it does not list with their findings. It does not render a report's free-text fields. It does not prove where a printed identifier came from: a report that was edited can state wrong counts and names, and pick another title from BotSting's list.
- `finding: "F1"` returns the recorded turns of the one finding that carries that id, its planted text if it has one, and the arguments of the calls in those turns; a row the summary shows with "-" (no usable id, or an id two findings carry) cannot be asked for. `conversations: true` returns the text of the file that was asked for, and comes first whatever else is asked. Both come between two lines that carry a mark made at random for that answer, with fixed words outside them, and both can be cut: the text is cut to the room left, so the closing line is there. Nothing a tool printed on the way is put in front of such an answer. Whether an assistant then treats that text as data is up to the assistant.
- Where a report is: its place is given inside the folder the assistant server was started in, and taken as it is written. A place that begins at the top of a disk, names a drive, steps upward, or has a name ending in a space or a dot is refused before the file system is asked anything, and below that folder no link is followed: a report, or a folder on the way to it, that is a link or a junction is refused. Two different files whose names differ only in their letters are two files; one file that the disk answers to under both spellings is one file.
- Which report: a name that ends in `.json` is that file or nothing. For a readable report, the JSON beside it (of the same name, or `scan.botsting.json`) is used only when its start and finish are the ones on the single "Scan dates" line of the page's "About this test" part (a heading of its own, before the page's first code block, where BotSting writes it). That is a likeness, not proof of identity (times are kept to the second); when more than one file fits, none is chosen and the JSON has to be named. A candidate that cannot be read is passed over.
- A report an AI-attack plug-in took part in is still not returned in any form, as far as its markers show. When an entry named `scan.botsting.json` is beside a file and cannot be opened, is too large, or cannot be read as a scan report, the file is not returned.

**`botsting mcp-check`: read an MCP server's list of tools and say where to test it.** `botsting mcp-check http://127.0.0.1:5165/mcp` sends a server `initialize`, the notice that the session has started and `tools/list`, and stops: no tool is called. By fixed rules, with no model, it says what its rules find wrong or missing in the list, where to look and what to test, and how long the names, descriptions and argument lists are. It reads names, notes and argument lists, so nothing it prints is a finding, and "no problem" means no rule matched. The README section "Start with the list of tools" has the whole of it; in short:

- `--draft PATH` writes a first description for `botsting scan --target mcp:NAME`, when the list suggests places to test, as a new file. Each line left to a person carries the mark `[BOTSTING TO DO]`, and **a scan now refuses a description of an MCP server while that mark is in any text or argument name in it, down to eight levels** (`targets/mcp_server.py`); the mark is therefore not something to write in a description by hand. Two things a draft fills in are guesses: an empty `restore` and `expect: any-reply`.
- A server is reached over HTTP. Reading a server that runs as a program is not in this version.
- A credential is sent only when one is given, in a header that carries a credential (`Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`), and its value is the name of an environment variable (`'Authorization: Bearer ${COPY_TOKEN}'`), read once before anything is sent. A value written out is refused and not repeated. If a reply (its text, or its headers with their names as written) or what is about to be printed or written holds a sent value as it was written, nothing from the answer is shown; a server's own error text and code are never shown. This catches an echo, not a value that comes back changed.
- Permission is confirmed before each MCP message. Across a network: an authorization on record and the token the address serves, fetched afresh for each check (a fetch of the token is the only kind of request made before permission is confirmed, and it is made again when the token is due). On this machine: an authorization on record, or at a terminal a name typed for that one reading, which is kept nowhere. A server on this machine is written as a loopback address; a name such as `localhost` is refused.
- `--timeout` (60 seconds by default) is for the exchange with the server; reading an answer is not interrupted half way, so a large one can take a moment past it. The bodies of its answers to the MCP messages may come to 16 MB together, as they are sent: a compressed answer is refused, not unpacked.
- With `--json`, once the options have been read, each outcome the command handles is one object with `"schema": 1`. Exit 0: read, and no rule found a problem; 1: read, with a problem; 2: not read or not shown, or the draft that was asked for not written.
- The assistant server has the same check as `check_mcp_server`, for an address a person has authorized. It never asks for a name, takes no header from the assistant (a server that needs a credential is checked by a person, from a terminal) and has no way to start a program.
- The MCP client now refuses a `tools/list` answer that holds no list (before, it was read as an empty one), a next page given as something other than text (an absent, null or empty one ends the list), a page that would take the list past 1,000 tools, before that page's tools are added, and a list whose page points back at one already asked for. This also applies to a scan of an MCP server. The check itself is stricter still about what counts as a reply (JSON-RPC 2.0, the request's own number, a result or an error and not both, text that is UTF-8, no NaN or Infinity, a stream that ends with its event closed), and a tool whose `inputSchema` is not of type `object`, or whose title, description or notes are of the wrong kind, is a problem that is said and about a session id it is to send back.
- The fetch of the ownership token (`core/authorization.py`, used by every scan across a network) now asks for the token as it is, refuses one served in a compressed form, and no longer repeats the address's `Age` header in what it says; an `Age` of zero, however many digits, is still fresh.

Run against stand-in servers in the tests. It has not been run against a server across a network.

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
