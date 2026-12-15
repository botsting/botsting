# BotSting for OpenAI Codex CLI

Connect BotSting's local stdio MCP server (`botsting mcp`) to Codex CLI.

## CLI setup

```bash
codex mcp add botsting -- botsting mcp
```

Or run `botsting connect --agent codex` (project `.codex/config.toml`) or
`botsting connect --agent codex --scope user` (`~/.codex/config.toml`).

## Manual configuration

Append `config.toml` from this folder to `~/.codex/config.toml` (or `.codex/config.toml` in a trusted project):

```toml
[mcp_servers.botsting]
command = "botsting"
args = ["mcp"]
```

## Authorization rule

Practice bots (`toy:vulnerable`, `toy:fixed`) need no permission. Before scanning your own bot, record
permission yourself in a terminal — agents never run `botsting authorize` for you:

```bash
botsting authorize http://127.0.0.1:8000 --by "Your Name" --scope "local test copy" --environment test
```
