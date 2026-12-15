# BotSting for Antigravity

Connect BotSting's local stdio MCP server (`botsting mcp`) to Antigravity CLI or IDE.

## CLI setup

```bash
agy mcp add botsting botsting mcp
```

Or run `botsting connect --agent antigravity` (workspace `.agents/mcp_config.json`) or
`botsting connect --agent antigravity --scope user` (`~/.gemini/config/mcp_config.json`).

## Manual configuration

Merge `mcp_config.json` from this folder into `~/.gemini/config/mcp_config.json` (global) or
`.agents/mcp_config.json` (workspace):

```json
{
  "mcpServers": {
    "botsting": {
      "command": "botsting",
      "args": ["mcp"]
    }
  }
}
```

## Authorization rule

Practice bots (`toy:vulnerable`, `toy:fixed`) need no permission. Before scanning your own bot, record
permission yourself in a terminal — agents never run `botsting authorize` for you:

```bash
botsting authorize http://127.0.0.1:8000 --by "Your Name" --scope "local test copy" --environment test
```
