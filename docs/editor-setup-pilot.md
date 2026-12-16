# BotSting editor setup pilot

## Invitation draft

Can you tell whether your editor will pick up an MCP project file? We are looking for ten developers to try a five-minute walkthrough in an empty folder. The preview runs locally and needs no model, account or existing project. We want to know where you hesitate and what you expect the editor to do next. Please share only timing and feedback, never credentials, project files or logs.

## Participant walkthrough

Use a development build that includes setup. The PyPI 0.0.7 release does not include this preview. From the pilot checkout, run `uv tool install .` in an isolated test environment. Installation can download packages.

1. Make an empty project in a disposable directory. Record your OS, editor, version and start time.
2. Run `botsting setup`. Record the time to the first useful result and what you think it checked.
3. If your editor is missing, run `botsting setup --agent cursor`. Substitute claude, codex or antigravity as appropriate.
4. Read the proposed command. If you want to try the project integration, run it only in the disposable directory. Repeat the preview.
5. Review the generated project entry before opening the editor. Follow your normal trust policy. Record whether the editor detected the entry, requested approval or showed a running server. Stop there.
6. Run `botsting setup --all --format html` with output redirected to a new HTML file as shown in the README. What would you do about a missing entry for an editor you do not use?

## Feedback form

- OS, editor and BotSting versions
- Seconds to install and seconds to first useful result
- First confusing phrase or step
- Did detection match your editor?
- File matched / editor recognized / awaiting approval / running / unknown
- Did you understand which command could write settings?
- What would make this worth using again?

## Maintainer checklist

Recruit across all four editors, including at least two Windows and two macOS or Linux users. Record counts as well as percentages. Ten people cannot establish a 95% population success rate. Collect no raw project data. Keep editor recognition and a running connection separate in results.

Local Windows evidence for 0.0.8.dev0 covers Python 3.11 to 3.13. Codex recognized the entry in a trusted disposable project. Claude Code awaited approval. Cursor and Antigravity still need native checks. Confirm the hosted matrix and publish the exact release version before posting public installation instructions.

## Announcement draft for after release

BotSting now previews MCP editor setup offline. Run `botsting setup` in your project to see which standard editor entries match and which files would change. Save a standalone HTML report or compare JSON snapshots in CI. The preview leaves project files alone. We would love feedback on editor detection and the clarity of the next step.
