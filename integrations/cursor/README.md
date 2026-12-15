# BotSting for Cursor

Connect BotSting's local stdio MCP server (`botsting mcp`) to Cursor.

## Quick setup

Run `botsting connect --agent cursor` (writes `.cursor/mcp.json` in your project) or
`botsting connect --agent cursor --scope user` (writes `~/.cursor/mcp.json`).

## Manual configuration

Copy `mcp.json` from this folder into `.cursor/mcp.json` (project scope) or `~/.cursor/mcp.json` (user scope):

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
