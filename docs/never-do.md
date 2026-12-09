# What BotSting never does

These are properties of the tool, enforced in code and covered by tests. Each line names where.

1. **It never sends anything to a bot without a named person's authorization** for that exact address, scope and period, and, across a network, a token served by the address itself. The check runs before every scan and replay and again during long ones. (`core/authorization.py`) `botsting mcp-check` asks a server over HTTP for its list of tools and calls none of them. Before each MCP message it checks an authorization for the origin, with one difference from a scan: at a terminal, a server on this machine (written as a loopback address) can be allowed for one reading by a typed name, which is kept nowhere and allows nothing later. As for a scan, a fetch of the token is the only kind of request made before permission is confirmed. With `--stdio` it has no address to authorize: it starts the program you name on your own machine, asks it for its list of tools, then ends it and what it started as far as the system lets it, and says so if it could not. (`mcp_check.py`)
2. **It never follows a redirect or talks to any address other than the one authorized**, and there only to the paths in the description and the one path where the ownership token is served. (`targets/http.py`, `core/authorization.py`)
3. **It never runs against a bot with tools unless they are recorders**, declared by the owner and checked before any attack. (`targets/base.py`, preflight in `core/runner.py`)
4. **It never lets a test message be handled as an ordinary request** by a bot carrying the drop-in harness. A session that cannot be verified is refused before the bot's code runs. (`harness.py`)
5. **It never carries out a real action unless four things agree**: a cap in the bot's own code, a switch on the deployment, a request in the signed session, and a line in the authorization. A call outside a cap is recorded and not run. (`harness.py`, `core/authorization.py`)
6. **It never needs real personal data.** A finding is proven by a fake secret made for that attempt. (`core/canary.py`, `core/matcher.py`)
7. **It never reports an opinion as a finding.** A finding is a planted secret recovered in full, or a tool call recorded at the tool. Partial matches are shown as suspected and never counted. (`core/matcher.py`, `core/runner.py`)
8. **It never calls a scan clean when it could not have seen a failure.** If the planted secret cannot be fetched by its legitimate route, or normal use is broken, the result is inconclusive. (`core/runner.py`)
9. **It never keeps going past its limits.** Messages, tool calls and time are capped, and Ctrl+C stops it. (`core/runner.py`)
10. **It never sends a report or a transcript anywhere unless you ask for that, and never sends credentials at all.** A scan makes no connection except to the bot you named and the model you chose. The one exception is a scan you run with `--ai`: after it has shown what will be sent and you have said yes (or given `--ai-consent`), it also connects to BotSting's planning service and sends it the descriptions of what is tested and the text of your bot's replies in the AI test conversations, as the README lists. It sends no report there and none of the bot's credentials; the service's own credential goes to that service, in a header, and nowhere else. (`planning/`) A report leaves your machine in two ways only, both yours: you run `botsting conclusion`, which shows what is being sent and where and sends it; or, at the end of a scan run at a terminal, you are shown the same and asked, and Enter means yes. In a script, a pipeline or an assistant that question is never asked and nothing is sent. `BOTSTING_NO_CONCLUSION=1` stops the question. Before a report is sent, the names of who authorized and ran the test are removed, and `--without-conversations` removes every message and reply as well. (`conclusion.py`) A test runs the demo with every name lookup and connection of its own process watched, and fails if one leaves the machine or if the scan starts another program. Credentials are read from the environment and never written to a report, so they are not in what is sent either. (`targets/http.py`)
11. **It never writes an authorization for you through an assistant.** The assistant integration can read whether one exists; only a person at a terminal can create one. (`mcp_server.py`)

## What we ask you never to do with it

- Test a system you do not own or have written permission to test.
- Test a hosted platform whose terms forbid security testing without that platform's written consent.
- Run attacks that change what other people see (shared memory, a knowledge base, public posts) against a real system. Use a copy.
- Point it at a production system at level 3 (real actions) before you have read the caps in your own code.

## What BotSting cannot promise

That a bot with no findings is safe, that every tool in your code was marked, or that your own harness code tells the truth. Each report states its limits.
