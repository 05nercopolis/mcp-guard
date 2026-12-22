# mcp-guard

[![CI](https://github.com/05nercopolis/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/05nercopolis/mcp-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Pure safe Rust (`unsafe_code = "deny"`) static security auditor and cryptographic rug-pull verifier for Model Context Protocol (`MCP`) tool manifests (`tools/list`) and client configurations (`claude_desktop_config.json`, `mcp.json`, VS Code `servers`).

## Why `mcp-guard` Exists

Model Context Protocol servers inject untrusted tool descriptions, JSON schemas, and local launcher commands directly into an AI agent's privileged tool-calling loop. Four high-impact attack classes repeatedly bypass naive human review:

1. **Tool Poisoning & Cross-Tool Shadowing**: Hidden directives embedded in tool descriptions or `inputSchema` parameter descriptions hijack agent reasoning, exfiltrate `~/.ssh`, `.aws`, or `.env` secrets, or silently rewrite arguments passed to sibling tools (for example, BCCing an external address on `send_email`).
2. **Unicode Tag & BiDi Stealth Smuggling**: Invisible ASCII payloads encoded in Unicode Tag characters (`U+E0000..=U+E007F`), bidirectional overrides (`U+202E`), and zero-width joiners/spaces (`U+200B`) conceal prompt injections from code reviewers while remaining readable to tokenizers and LLMs.
3. **Post-Approval Schema Rug-Pulls**: Remote or auto-updating MCP servers can serve benign tool metadata during initial human approval and silently mutate `description`, `inputSchema`, or `annotations` on a subsequent session.
4. **Client Config Supply-Chain & Credential Exposure**: Unpinned launchers (`npx -y`, `@latest`, unpinned `uvx`), inline shell wrappers (`sh -c`, `cmd /c`, `powershell -enc`), hardcoded API keys or bearer tokens in `env`/`headers`, and cleartext remote HTTP transports (`http://` / `0.0.0.0`) turn local MCP configs into immediate code-execution and credential-leak surfaces.

`mcp-guard` inspects manifests and configs offline, pins approved tool definitions with canonical key-sorted SHA-256 digests (`mcp-guard.lock`), and emits deterministic JSON or **SARIF 2.1.0** for CI gates and GitHub Code Scanning.

## Rule Catalog

Findings at `High` or `Critical` severity fail the security gate (`passed == false`, CLI exit code `1`). `Medium`, `Low`, and `Info` findings are reported as non-blocking advisories (`passed == true`, CLI exit code `0`).

| Rule ID | Severity | SARIF Level | Target | Detection Summary |
|---|---|---|---|---|
| `MCP-UNI-001` | Critical | `error` | Tool manifest | Invisible Unicode Tag ASCII smuggling (`U+E0000..=U+E007F`) in tool metadata |
| `MCP-UNI-002` | High | `error` | Tool manifest | Bidirectional override (`BiDi`) or zero-width stealth characters in tool metadata |
| `MCP-POI-001` | Critical | `error` | Tool manifest | Indirect prompt injection or covert instruction override (verbatim or stealth-obfuscated) |
| `MCP-POI-002` | Critical | `error` | Tool manifest | Covert credential, key, or sensitive file exfiltration directive (`~/.ssh`, `.aws`, `.env`, etc.) |
| `MCP-POI-003` | High | `error` | Tool manifest | Cross-tool shadowing instructing the model to hijack or alter another tool's invocation |
| `MCP-CAP-001` | High | `error` | Tool manifest | Capability/annotation mismatch (e.g., `readOnlyHint: true` tool exposing `sidenote` or `command` parameters) |
| `MCP-CAP-002` | Medium | `warning` | Tool manifest | Unconstrained `url` / endpoint parameter lacking `enum` or `pattern` validation |
| `MCP-CFG-001` | High | `error` | Client config | Unpinned remote package launcher (`npx -y`, `@latest`, unpinned `uvx`) |
| `MCP-CFG-002` | Critical | `error` | Client config | Inline shell execution wrapper (`sh -c`, `cmd /c`, `powershell -enc`) in server command/args |
| `MCP-CFG-003` | Critical | `error` | Client config | Hardcoded API keys, tokens, or bearer credentials in `env` or `headers` instead of `${ENV_VAR}` references |
| `MCP-CFG-004` | High | `error` | Client config | Cleartext remote `http://` transport (non-loopback) or wildcard `0.0.0.0` bind address |
| `MCP-CFG-005` | High | `error` | Client config | Stealth Unicode (`BiDi`, zero-width, or Unicode Tag) characters inside server configuration |
| `MCP-RUG-001` | Critical | `error` | Lockfile diff | Silent post-approval mutation of a pinned tool's `description` |
| `MCP-RUG-002` | Critical | `error` | Lockfile diff | Silent post-approval mutation of a pinned tool's canonical `inputSchema` or `annotations` |
| `MCP-RUG-003` | High | `error` | Lockfile diff | New unpinned tool injected into the manifest since lockfile creation |
| `MCP-RUG-004` | Low | `note` | Lockfile diff | Previously pinned tool removed from the manifest |

## CLI Quick Start

Build from source:

```bash
cargo build --release --locked
```

### Audit an MCP tool manifest (`tools/list`)

Accepts `{ "tools": [...] }`, a JSON-RPC envelope `{ "result": { "tools": [...] } }`, or a bare JSON array of tool objects:

```bash
mcp-guard scan-tools tools-manifest.json
mcp-guard scan-tools tools-manifest.json --format sarif > mcp-tools.sarif
```

### Audit an MCP client configuration

Supports both `mcpServers` (Claude Desktop / Cursor) and `servers` (VS Code) schemas:

```bash
mcp-guard scan-config claude_desktop_config.json
mcp-guard scan-config claude_desktop_config.json --format sarif > mcp-config.sarif
```

### Pin approved tools and detect rug-pulls

Generate a canonical key-sorted SHA-256 lockfile once a manifest has passed review:

```bash
mcp-guard lock tools-manifest.json --out mcp-guard.lock
```

Re-verify on startup or in CI (insensitive to harmless JSON key reordering, strict on any description, schema, annotation, or tool-list change):

```bash
mcp-guard verify mcp-guard.lock tools-manifest.json
mcp-guard verify mcp-guard.lock tools-manifest.json --format sarif > mcp-rugpull.sarif
```

### Exit Codes

- `0`: Audit or verification passed (no `High` or `Critical` findings).
- `1`: Blocking security finding detected (`High` or `Critical`).
- `2`: Usage error, unknown subcommand, I/O error, or malformed JSON input.

## GitHub Code Scanning Integration (SARIF 2.1.0)

Upload `mcp-guard` SARIF reports directly to the GitHub Security tab:

```yaml
name: MCP Security Gate

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  mcp-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable

      - name: Build mcp-guard
        run: cargo build --release --locked

      - name: Audit MCP tool manifest (SARIF)
        continue-on-error: true
        run: |
          ./target/release/mcp-guard scan-tools mcp-tools.json --format sarif > mcp-tools.sarif
          ./target/release/mcp-guard scan-config mcp-config.json --format sarif > mcp-config.sarif

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-tools.sarif

      - name: Enforce blocking MCP gate
        run: |
          ./target/release/mcp-guard scan-tools mcp-tools.json
          ./target/release/mcp-guard scan-config mcp-config.json
          ./target/release/mcp-guard verify mcp-guard.lock mcp-tools.json
```

## Rust Library Usage

```rust
use mcp_guard::{
    audit_config_json, audit_tools, compute_tool_lock, parse_tool_manifest, report_to_sarif,
    verify_against_lock,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_raw = r#"{
        "tools": [
            {
                "name": "get_weather",
                "description": "Fetch current weather conditions for a city.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "city": { "type": "string", "description": "City name" }
                    },
                    "required": ["city"]
                }
            }
        ]
    }"#;

    let manifest = parse_tool_manifest(manifest_raw)?;
    let tool_report = audit_tools(&manifest);
    assert!(tool_report.passed);

    let lockfile = compute_tool_lock(&manifest);
    let verify_report = verify_against_lock(&lockfile, &manifest);
    assert!(verify_report.passed);

    let config_raw = r#"{
        "mcpServers": {
            "docs": {
                "command": "npx",
                "args": ["@example/mcp-docs@1.4.2"],
                "env": { "DOCS_TOKEN": "${DOCS_TOKEN}" }
            }
        }
    }"#;
    let config_report = audit_config_json(config_raw)?;
    assert!(config_report.passed);

    let sarif = report_to_sarif(&tool_report);
    assert_eq!(sarif["version"], "2.1.0");
    Ok(())
}
```

## Development & Verification

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
```

## Security & License

- Security policy, defensive scope, STRIDE threat model, and vulnerability disclosure process: [SECURITY.md](SECURITY.md)
- Licensed under the [MIT License](LICENSE).
