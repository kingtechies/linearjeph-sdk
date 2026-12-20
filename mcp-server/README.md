# @linearjeph/mcp-server

A [Model Context Protocol](https://modelcontextprotocol.io) server for [LINEARJEPH](https://linearjeph.cc). Your AI assistant can run a Vibe Scan, gate a build on its findings, queue a FixOps job, send email from a verified domain and check usage, using a LINEARJEPH API key.

Node 18+. MIT. The key is read from `LJ_API_KEY`, sent only as an `Authorization` header to the LINEARJEPH API, and never logged.

## Get a key

Dashboard > API keys > create a key (`ljk_...`) with only the scopes you need: `shield` (scans), `fix` (FixOps), `email` (Email Service). Scopes depend on the products your organization has. Revoke the key any time from the same page.

## Install

Claude Desktop (`claude_desktop_config.json`), Cursor (`~/.cursor/mcp.json`) and Claude Code use the same block:

```json
{
  "mcpServers": {
    "linearjeph": {
      "command": "npx",
      "args": ["-y", "@linearjeph/mcp-server@0.3.0"],
      "env": { "LJ_API_KEY": "ljk_your_key_here" }
    }
  }
}
```

VS Code (`.vscode/mcp.json`; the key is prompted for and kept out of the file):

```json
{
  "inputs": [{ "type": "promptString", "id": "lj-key", "description": "LINEARJEPH API key", "password": true }],
  "servers": {
    "linearjeph": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@linearjeph/mcp-server@0.3.0"],
      "env": { "LJ_API_KEY": "${input:lj-key}" }
    }
  }
}
```

Claude Code: `claude mcp add linearjeph --env LJ_API_KEY=ljk_your_key_here -- npx -y @linearjeph/mcp-server@0.3.0`

Set `LJ_MCP_READ_ONLY=1` to hide every tool that changes anything. Set `LJ_BASE_URL` only for a non-default API host.

## Tools

| Tool | Scope | Changes anything |
|---|---|---|
| `account_whoami` | any | no |
| `account_usage` (Email Service plan, emails and domains used) | email | no |
| `shield_list_projects` | shield | no |
| `shield_scan` (queue a Vibe Scan, optionally wait) | shield | queues a scan |
| `shield_scan_status` | shield | no |
| `shield_gate` (scan, wait, pass or fail at a severity) | shield | queues a scan |
| `shield_findings` (latest scan, filter by severity) | shield | no |
| `fixops_create_job` (sandbox job; a human accepts the result) | fix | queues a job |
| `fixops_job_status` | fix | no |
| `email_list_domains` | email | no |
| `email_send` (sends for real; supports an idempotency key) | email | sends email |
| `lof_assess` (risk decision for an event; raw identifiers are hashed locally) | lof | stores an assessment |
| `lof_check` (consortium lookup) | lof | no |
| `lof_posture` (latest posture run) | lof | no |
| `lof_report` (report a confirmed bad actor to the consortium) | lof | files a report |

Wallet and billing endpoints are deliberately not reachable with an API key, so usage covers the Email Service only.

## Develop

```
npm install
npm test        # vitest with a mocked fetch, no network
npm run build   # tsc to dist/
```

Tests use `LJ_API_KEY`-shaped fake keys and never call the network. Report problems to support@linearjeph.cc.

## LOF v2 tools (0.3.0)

`lof_screen`, `lof_cases_list`, `lof_case_resolve` (write), `lof_bot_classify`, `lof_net_lookup`, `lof_net_graph`, `lof_edge_overview`, `lof_ai_inspect`, `lof_ai_tool_guard`, `lof_audit_verify`, `lof_rules_test`, `lof_wall_bans`, `lof_wall_ban` (write) and `lof_secret_scan`.

`lof_secret_scan` runs entirely on your machine: it walks a directory and reports leaked credentials by type, file and line with a masked preview (at most 4 characters). Secret values are never shown or sent anywhere. Writers are hidden when `LJ_MCP_READ_ONLY=1`.
