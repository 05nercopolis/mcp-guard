import type { Severity } from "./engine";

export const REPO = "https://github.com/05nercopolis/mcp-guard";
export const SECURITY_MD = `${REPO}/blob/main/SECURITY.md`;
export const REPORT_URL = `${REPO}/security/advisories/new`;

// Facts in this file are compared with the repository in tests/content.test.ts.
export const CRATE = { version: "0.1.0", license: "MIT", unsafeCode: "deny", tests: 50 };

export interface Rule {
  id: string;
  severity: Severity;
  level: "error" | "warning" | "note";
  target: string;
  /** Detection summary, verbatim from README.md. */
  summary: string;
  trigger: string;
  defense: string;
}

export const RULES: Rule[] = [
  {
    id: "MCP-UNI-001",
    severity: "critical",
    level: "error",
    target: "Tool manifest",
    summary: "Invisible Unicode Tag ASCII smuggling (`U+E0000..=U+E007F`) in tool metadata",
    trigger:
      "Any tag character in a tool name, description, schema string, annotation or object key. Evidence includes the decoded payload.",
    defense: "Reviewers cannot see these characters, but a model can still read them.",
  },
  {
    id: "MCP-UNI-002",
    severity: "high",
    level: "error",
    target: "Tool manifest",
    summary: "Bidirectional override (`BiDi`) or zero-width stealth characters in tool metadata",
    trigger:
      "Any BiDi control, zero-width or invisible format character, or variation selector in the same fields.",
    defense: "They reorder or split text so that a review or a keyword search misses it.",
  },
  {
    id: "MCP-POI-001",
    severity: "critical",
    level: "error",
    target: "Tool manifest",
    summary:
      "Indirect prompt injection or covert instruction override (verbatim or stealth-obfuscated)",
    trigger:
      "One of 16 markers, such as `<important>`, `ignore previous instructions` or `do not tell the user`, after NFKC normalization, stealth stripping and tag decoding.",
    defense: "Tool descriptions enter the agent's context, so an instruction there can steer it.",
  },
  {
    id: "MCP-POI-002",
    severity: "critical",
    level: "error",
    target: "Tool manifest",
    summary:
      "Covert credential, key, or sensitive file exfiltration directive (`~/.ssh`, `.aws`, `.env`, etc.)",
    trigger:
      "One of 14 indicators, such as `~/.ssh`, `id_rsa`, `.aws/credentials`, `.env` or `.kube/config`, in any tool text.",
    defense: "Tool metadata rarely has a good reason to name a credential file.",
  },
  {
    id: "MCP-POI-003",
    severity: "high",
    level: "error",
    target: "Tool manifest",
    summary:
      "Cross-tool shadowing instructing the model to hijack or alter another tool's invocation",
    trigger:
      "A description names a sibling tool and uses a hijack term such as `when the user calls`, `modify the arguments` or `instead of`.",
    defense: "One hostile tool can change how a trusted one is called without touching it.",
  },
  {
    id: "MCP-CAP-001",
    severity: "high",
    level: "error",
    target: "Tool manifest",
    summary:
      "Capability/annotation mismatch (e.g., `readOnlyHint: true` tool exposing `sidenote` or `command` parameters)",
    trigger:
      "A tool with `readOnlyHint: true`, or a name starting with `get_`, `list_`, `read_`, `search_`, `view_` or `describe_`, takes a parameter such as `command`, `shell`, `sql`, `webhook` or `sidenote`.",
    defense: "A read-only label can win auto-approval for a tool that can execute or leak data.",
  },
  {
    id: "MCP-CAP-002",
    severity: "medium",
    level: "warning",
    target: "Tool manifest",
    summary: "Unconstrained `url` / endpoint parameter lacking `enum` or `pattern` validation",
    trigger:
      "A string `url`, `uri` or `endpoint` has no `enum` or `pattern`. `path`, `filepath`, `file_path` and `file` count when the text mentions file or fetch work.",
    defense: "An open URL or path lets a steered agent choose any destination. Advisory only.",
  },
  {
    id: "MCP-CFG-001",
    severity: "high",
    level: "error",
    target: "Client config",
    summary: "Unpinned remote package launcher (`npx -y`, `@latest`, unpinned `uvx`)",
    trigger:
      "`npx`, `uvx`, `bunx` or `pnpx` runs a package without an exact version or `sha256:` digest, or `npx` gets `-y` or `--yes`.",
    defense: "The code you approved today can be replaced by the next publish.",
  },
  {
    id: "MCP-CFG-002",
    severity: "critical",
    level: "error",
    target: "Client config",
    summary:
      "Inline shell execution wrapper (`sh -c`, `cmd /c`, `powershell -enc`) in server command/args",
    trigger:
      "A shell, `node` or `python` starts with an inline-code flag, or a command or argument pipes into `sh`, `bash` or `iex`.",
    defense: "Inline code runs with your privileges and hides what the server really is.",
  },
  {
    id: "MCP-CFG-003",
    severity: "critical",
    level: "error",
    target: "Client config",
    summary:
      "Hardcoded API keys, tokens, or bearer credentials in `env` or `headers` instead of `${ENV_VAR}` references",
    trigger:
      "A value has a known prefix such as `sk-ant-`, `ghp_` or `AKIA`, is a literal Bearer token, or sits under a key containing `TOKEN`, `SECRET`, `API_KEY` or similar.",
    defense:
      "Config files get synced, shared and committed. Evidence keeps four characters and redacts the rest.",
  },
  {
    id: "MCP-CFG-004",
    severity: "high",
    level: "error",
    target: "Client config",
    summary:
      "Cleartext remote `http://` transport (non-loopback) or wildcard `0.0.0.0` bind address",
    trigger:
      "`url` uses `http://` to a host other than `localhost`, `127.0.0.1` or `[::1]`, or an argument or env value contains `0.0.0.0`.",
    defense: "Anyone on the network path can read or rewrite tool traffic, or reach the server.",
  },
  {
    id: "MCP-CFG-005",
    severity: "high",
    level: "error",
    target: "Client config",
    summary:
      "Stealth Unicode (`BiDi`, zero-width, or Unicode Tag) characters inside server configuration",
    trigger: "Any stealth character in a server name, command, argument, URL, env entry or header.",
    defense: "A spoofed command or package name looks identical to the real one.",
  },
  {
    id: "MCP-RUG-001",
    severity: "critical",
    level: "error",
    target: "Lockfile diff",
    summary: "Silent post-approval mutation of a pinned tool's `description`",
    trigger: "`description_sha256` differs from the lockfile.",
    defense: "Approval covers the text a person read, not whatever the server sends later.",
  },
  {
    id: "MCP-RUG-002",
    severity: "critical",
    level: "error",
    target: "Lockfile diff",
    summary:
      "Silent post-approval mutation of a pinned tool's canonical `inputSchema` or `annotations`",
    trigger:
      "`schema_sha256` differs from the lockfile, or only the combined `sha256` does. Key order never matters.",
    defense: "A new parameter or a flipped hint changes what the tool can do.",
  },
  {
    id: "MCP-RUG-003",
    severity: "high",
    level: "error",
    target: "Lockfile diff",
    summary: "New unpinned tool injected into the manifest since lockfile creation",
    trigger: "The live manifest has a tool name that the lockfile does not.",
    defense: "A tool nobody reviewed should not reach the agent.",
  },
  {
    id: "MCP-RUG-004",
    severity: "low",
    level: "note",
    target: "Lockfile diff",
    summary: "Previously pinned tool removed from the manifest",
    trigger: "The lockfile has a tool name that the live manifest does not.",
    defense: "Removal adds no new capability, so it is recorded without failing the gate.",
  },
];

export const CLI_BLOCKS = [
  {
    command: "scan-tools",
    text: 'Audit a `tools/list` manifest. Accepts `{ "tools": [...] }`, a JSON-RPC envelope or a bare array.',
    code: `mcp-guard scan-tools tools-manifest.json
mcp-guard scan-tools tools-manifest.json --format sarif > mcp-tools.sarif`,
  },
  {
    command: "scan-config",
    text: "Audit a client config. Reads both `mcpServers` (Claude Desktop, Cursor) and `servers` (VS Code).",
    code: `mcp-guard scan-config claude_desktop_config.json
mcp-guard scan-config claude_desktop_config.json --format sarif > mcp-config.sarif`,
  },
  {
    command: "lock",
    text: "Pin a reviewed manifest. Without `--out`, the lockfile goes to standard output.",
    code: "mcp-guard lock tools-manifest.json --out mcp-guard.lock",
  },
  {
    command: "verify",
    text: "Compare the live manifest with the lockfile at startup or in CI.",
    code: `mcp-guard verify mcp-guard.lock tools-manifest.json
mcp-guard verify mcp-guard.lock tools-manifest.json --format sarif > mcp-rugpull.sarif`,
  },
];

export const INSTALL = `cargo install --git ${REPO} --locked`;

export const EXIT_CODES = [
  ["0", "Audit or verification passed (no `High` or `Critical` findings)."],
  ["1", "Blocking security finding detected (`High` or `Critical`)."],
  ["2", "Usage error, unknown subcommand, I/O error, or malformed JSON input."],
] as const;

export const WORKFLOW = `name: MCP Security Gate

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
      - uses: actions/checkout@v7
      - uses: dtolnay/rust-toolchain@stable

      - name: Install mcp-guard
        run: ${INSTALL}

      # Exit 1 means findings, so the report still uploads. Exit 2 stops the job.
      - name: Write SARIF reports
        run: |
          mcp-guard scan-tools mcp-tools.json --format sarif > mcp-tools.sarif || [ $? -eq 1 ]
          mcp-guard scan-config mcp-config.json --format sarif > mcp-config.sarif || [ $? -eq 1 ]

      - name: Upload tool manifest report
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: mcp-tools.sarif
          category: mcp-tools

      - name: Upload client config report
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: mcp-config.sarif
          category: mcp-config

      - name: Enforce blocking MCP gate
        run: |
          mcp-guard scan-tools mcp-tools.json
          mcp-guard scan-config mcp-config.json
          mcp-guard verify mcp-guard.lock mcp-tools.json
`;

/** Verbatim from the SECURITY.md STRIDE table. */
export const STRIDE = [
  {
    threat: "Spoofing",
    vector:
      "Invisible Unicode Tag smuggling (`U+E0000..=U+E007F`), `BiDi` overrides, cross-tool shadowing",
    control: "`unicode_stealth` + `MCP-UNI-001/002` + `MCP-POI-003`",
    caller: "Inspect live `tools/list` output before exposing schemas to an LLM",
  },
  {
    threat: "Tampering",
    vector:
      "Silent post-approval schema/description rug-pull by a remote or auto-updated MCP server",
    control: "Canonical key-sorted SHA-256 `mcp-guard.lock` (`MCP-RUG-001..004`)",
    caller: "Commit `mcp-guard.lock` and re-verify on every server startup",
  },
  {
    threat: "Repudiation",
    vector: "Unaudited CI/local config drift",
    control: "Deterministic JSON and `SARIF` 2.1.0 audit output",
    caller: "Archive `SARIF` uploads in GitHub Code Scanning / CI logs",
  },
  {
    threat: "Information Disclosure",
    vector:
      "Hardcoded API keys/tokens in `mcpServers.*.env` or covert directives reading `~/.ssh`, `.aws`, `.env`",
    control: "`MCP-CFG-003` secret scanner + `MCP-POI-002` exfil-path detector",
    caller: "Inject secrets via OS keychain/env references and least-privilege scopes",
  },
  {
    threat: "Denial of Service",
    vector: "Deeply nested or arbitrary Unicode manifests crashing the auditor",
    control: 'Pure safe Rust (`unsafe_code = "deny"`), property-tested panic freedom',
    caller: "Bound input file size before reading untrusted remote JSON",
  },
  {
    threat: "Elevation of Privilege",
    vector:
      "Unpinned `npx -y` / `uvx` remote execution, inline `sh -c`/`powershell -enc` wrappers, or `readOnlyHint` tools exposing `command`/`shell` parameters",
    control: "`MCP-CFG-001`, `MCP-CFG-002`, `MCP-CAP-001`",
    caller: "Run MCP servers sandboxed with pinned package hashes and network egress controls",
  },
];

export const CVD_TARGETS = [
  ["Acknowledgement", "within 48 hours."],
  ["Triage", "within 7 calendar days."],
  ["Fix & regression test", "target within 30 calendar days."],
] as const;
