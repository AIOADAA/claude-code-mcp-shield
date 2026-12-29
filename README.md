# claude-code-mcp-shield

[![CI](https://github.com/AIOADAA/claude-code-mcp-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/AIOADAA/claude-code-mcp-shield/actions/workflows/ci.yml)

Claude Code asks to read `.env`. The pre-hook denies the read. It stays silent
for `README.md`, so Claude Code keeps its usual permission prompts. A separate
post-hook warns when a tool returns text that tries to give the model orders.

Python 3.10+ · MIT · No runtime dependencies. Checks run offline.
[Try the live simulator](https://aioadaa.github.io/claude-shield/).

## 10-second quickstart

From a trusted checkout:

```sh
python -m pip install .
claude-code-mcp-shield demo
claude-code-mcp-shield install --scope project --dry-run
```

The demo inspects ten samples without running the sample commands. To enable
both hooks, run `claude-code-mcp-shield install --scope project`. Review
`.claude/settings.json` and restart Claude Code. Use `--scope user` for
`~/.claude/settings.json` or `--settings-path PATH` for a custom file.
Each change to an existing file saves its previous bytes in `settings.json.bak`.
`claude-code-mcp-shield uninstall --scope project` removes the installed hooks.
Keep the Python environment in place until you uninstall.

### Hook settings

For an interpreter at `/usr/bin/python3`, a fresh install writes:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "/usr/bin/python3 -m claude_code_mcp_shield hook-pre"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {"type": "command", "command": "/usr/bin/python3 -m claude_code_mcp_shield hook-post"}
        ]
      }
    ]
  }
}
```

`hook-pre` reads one JSON object from stdin. Invalid input or an event over
2 MiB produces a JSON denial with exit status 0. Add `--exit-code-2` to send
denials to stderr with status 2. For file tools, `--workspace DIR` sets the
boundary; otherwise the hook uses the event's `cwd` when present. `hook-post`
returns warnings as `additionalContext` with status 0. Clean events print nothing.

## Five layers of defense

| Layer | What it checks | Result |
|---|---|---|
| File paths | Read, Write, Edit, MultiEdit, Glob and Grep paths, including resolved links | Deny protected paths and workspace escapes |
| Shell | Bash, PowerShell and Shell command text | Deny known deletion, download and credential transfer patterns |
| URLs | WebFetch and nested MCP URL arguments | Require HTTPS and a DNS name; reject IP literals and embedded credentials |
| Tool responses | Nested text, invisible controls and instruction overrides | Warn after execution |
| MCP configuration | Package pins, endpoints, credential markers and SHA-256 digests | Report findings and configuration drift |

## Review MCP changes

```sh
claude-code-mcp-shield audit-config .mcp.json --json
claude-code-mcp-shield lock .mcp.json --out mcp.lock.json
claude-code-mcp-shield verify-lock .mcp.json --lock mcp.lock.json
```

The same commands accept `claude_desktop_config.json`. Review the `mcpServers`
map before creating a lock. The lock contains server names, a digest for each
server and a whole-file digest over canonical JSON. Verification reports added,
removed and modified servers. Findings or drift return 1; file or format errors
return 2. Run `claude-code-mcp-shield doctor` for an offline self-check.

## Limitations

Use these checks as defense in depth. They provide no sandbox or guarantee
against prompt injection. Shell patterns can miss computed commands or flag
quoted examples. File checks inspect requested paths without enumerating glob
matches. Files can change after inspection. URL checks perform no DNS lookups
and cannot see redirects or the final destination. Post-hook warnings cannot undo
a tool call. Review unfamiliar MCP servers and keep lockfiles under separate
access controls. See [security guidance](SECURITY.md).

## 한국어 요약

Claude Code가 민감한 파일에 접근하거나 위험한 명령을 실행하려 할 때 차단합니다.
도구 응답에 지시문이나 숨은 문자가 있으면 경고합니다. `demo`로 동작을 확인한 뒤
`install --scope project`로 현재 프로젝트에 적용하세요. MCP 설정 변경은
`verify-lock`으로 확인할 수 있습니다.
