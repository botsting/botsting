"""AI attacks through BotSting's planning service: the client (`--ai`).

A scan run with `--ai` asks a remote service what to try next and carries that out itself. The split:

- This package decides nothing about what a message says. It asks the service for the next action over HTTPS,
  checks that the answer is one the protocol allows for the objective and the state the scan is in, hands the
  action's text to the runner's channel exactly as it arrived, and reports back the application's reply. It holds no
  message text, no tactic, no classifier of replies, no model and no model client. When the service cannot be
  reached, answers outside the protocol or says to stop, the AI part of the scan ends and the report says so; no
  message is made up here in its place, and no action is carried out a second time.
- The runner does everything else, as for any strategy: permission, the limits, the planted values, the judging, the
  replays and the report. Nothing the service sends can change any of them.

The modules:

- protocol.py    the wire values, limits and refusals. No I/O.
- transport.py   HTTPS to one origin written in the code; the same bytes on every retry, at most three tries.
- credential.py  the credential in a private file in the user's profile; `botsting login` and `botsting logout`.
- journal.py     each scan's own private record, written before an action is carried out, that it was started.
- executor.py    the strategy the runner calls: one session per objective, one action at a time.
- wiring.py      `--ai` and `--ai-consent`: the notice of what is sent, and the question before the first upload.
"""
