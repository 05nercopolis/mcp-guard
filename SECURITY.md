# Security Policy

## Defensive Scope

`mcp-guard` is a purely defensive static analyzer and cryptographic schema-pinning utility for Model Context Protocol (`MCP`) tool manifests and client configurations. All malicious prompt-injection, Unicode-smuggling, and rug-pull samples in `tests/` exist solely as static regression fixtures.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

To report a detection bypass, canonical-hashing collision/ambiguity, parser crash, or `SARIF` escaping bug:

1. Submit a private advisory via **Security -> Advisories -> Report a vulnerability** on `05nercopolis/mcp-guard`.
2. Provide the affected commit/version, minimal reproducing JSON input, expected rule ID, and observed output.

### Response Targets

- **Acknowledgement:** within 48 hours.
- **Triage:** within 7 calendar days.
- **Fix & regression test:** target within 30 calendar days.

## Threat Model (STRIDE Summary)

| Threat | MCP Attack Vector | `mcp-guard` Control | Caller Responsibility |
|---|---|---|---|
| **Spoofing** | Invisible Unicode Tag smuggling (`U+E0000..=U+E007F`), `BiDi` overrides, cross-tool shadowing | `unicode_stealth` + `MCP-UNI-001/002` + `MCP-POI-003` | Inspect live `tools/list` output before exposing schemas to an LLM |
| **Tampering** | Silent post-approval schema/description rug-pull by a remote or auto-updated MCP server | Canonical key-sorted SHA-256 `mcp-guard.lock` (`MCP-RUG-001..004`) | Commit `mcp-guard.lock` and re-verify on every server startup |
| **Repudiation** | Unaudited CI/local config drift | Deterministic JSON and `SARIF` 2.1.0 audit output | Archive `SARIF` uploads in GitHub Code Scanning / CI logs |
| **Information Disclosure** | Hardcoded API keys/tokens in `mcpServers.*.env` or covert directives reading `~/.ssh`, `.aws`, `.env` | `MCP-CFG-003` secret scanner + `MCP-POI-002` exfil-path detector | Inject secrets via OS keychain/env references and least-privilege scopes |
| **Denial of Service** | Deeply nested or arbitrary Unicode manifests crashing the auditor | Pure safe Rust (`unsafe_code = "deny"`), property-tested panic freedom | Bound input file size before reading untrusted remote JSON |
| **Elevation of Privilege** | Unpinned `npx -y` / `uvx` remote execution, inline `sh -c`/`powershell -enc` wrappers, or `readOnlyHint` tools exposing `command`/`shell` parameters | `MCP-CFG-001`, `MCP-CFG-002`, `MCP-CAP-001` | Run MCP servers sandboxed with pinned package hashes and network egress controls |
