# redact-mcp-rs

Read-only MCP server with one tool: `redact_text`. It masks **emails**, **phone-like spans**, **money-like amounts**, and (under a public ceiling) **UUIDs** in messy text with regexes — no LLM and no network. Agents use it so free text can reach a cloud model only after local scrubbing.

Part of [Agent Raft](https://github.com/cryptoblinx/agent-raft): enterprise confidentiality at the tool edge.

## Caps

| Limit | Value |
| --- | --- |
| Input | 8_000 characters |
| Output text | 8_000 characters |

## Sensitivity ceiling

Honors [`RAFT_SENSITIVITY_CEILING`](https://github.com/cryptoblinx/agent-raft/blob/master/SECURITY.md):

| Ceiling | Masks |
| --- | --- |
| `public` | emails, phones, amounts, UUIDs → `[EMAIL]` / `[PHONE]` / `[AMOUNT]` / `[UUID]` |
| `internal` (default) | emails, phones, amounts (UUIDs kept for CRM-style refs) |
| `restricted` | same as internal for this tool’s classes |

Audit logs tool name, allow, ceiling, and mask counts — not raw text.

## Configure (Cursor)

```json
{
  "mcpServers": {
    "redact": {
      "command": "redact-mcp-rs",
      "env": {
        "RAFT_SENSITIVITY_CEILING": "public"
      }
    }
  }
}
```

No API keys. High-sensitivity demo hosts should set the ceiling to `public`.

## Tests

```
cargo test
cargo clippy --all-targets -- -D warnings
```

## License

MIT OR Apache-2.0.
