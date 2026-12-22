//! Static security auditor and cryptographic rug-pull verifier for Model Context Protocol
//! (`MCP`) tool manifests and client configuration files.
//!
//! Defends host environments and AI agents against:
//! 1. [`unicode_stealth`]: Unicode Tag ASCII smuggling (`U+E0000..=U+E007F`), `BiDi` overrides,
//!    and invisible zero-width character spoofing.
//! 2. [`tool_poisoning`]: Indirect prompt injection, covert credential/file exfiltration
//!    directives, cross-tool shadowing, and capability/annotation mismatches in `tools/list`.
//! 3. [`config_audit`]: Unpinned remote launchers (`npx -y`, `uvx`), inline shell wrappers,
//!    hardcoded secrets in `env`/`headers`, and cleartext remote transports in `MCP` configs.
//! 4. [`lockfile`]: Canonical SHA-256 tool-definition pinning (`mcp-guard.lock`) detecting silent
//!    post-approval rug-pull mutations across tool descriptions, schemas, and annotations.
//! 5. [`sarif`]: `SARIF` 2.1.0 report generation for CI security gates and GitHub Code Scanning.

pub mod config_audit;
pub mod lockfile;
pub mod sarif;
pub mod tool_poisoning;
pub mod unicode_stealth;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use config_audit::{audit_config_json, audit_config_value};
pub use lockfile::{
    ToolLockEntry, ToolLockfile, canonical_json_bytes, compute_tool_lock, verify_against_lock,
};
pub use sarif::report_to_sarif;
pub use tool_poisoning::audit_tools;
pub use unicode_stealth::{
    StealthHit, decode_unicode_tags, scan_unicode_stealth, strip_stealth_chars,
};

/// Severity levels for `mcp-guard` findings ordered `Info < Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the `SARIF` 2.1.0 result level (`note`, `warning`, or `error`).
    #[must_use]
    pub const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Returns `true` for severities that fail a CI security gate (`High` or `Critical`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// A single structured defensive security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub target: String,
    pub location: String,
    pub message: String,
    pub evidence: String,
}

/// Complete audit outcome returned by manifest, config, and lockfile checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub target_kind: String,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    /// Constructs a report whose `passed` flag is `false` whenever any finding is blocking.
    #[must_use]
    pub fn from_findings(target_kind: impl Into<String>, findings: Vec<Finding>) -> Self {
        let passed = !findings.iter().any(|f| f.severity.is_blocking());
        Self {
            target_kind: target_kind.into(),
            passed,
            findings,
        }
    }
}

/// A single `MCP` tool definition from `tools/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpTool {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, rename = "inputSchema")]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub annotations: serde_json::Value,
}

/// Collection of `MCP` tools extracted from a `tools/list` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolManifest {
    pub tools: Vec<McpTool>,
}

/// Errors returned when loading or parsing `MCP` manifests, configs, or lockfiles.
#[derive(Debug, Error)]
pub enum GuardError {
    #[error("invalid JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest shape: {0}")]
    InvalidShape(String),
}

/// Parses an `MCP` tool manifest from `{ "tools": [...] }`, a JSON-RPC `tools/list` response
/// `{ "result": { "tools": [...] } }`, or a bare JSON array of tool objects.
///
/// # Errors
/// Returns [`GuardError::InvalidJson`] on malformed JSON or [`GuardError::InvalidShape`] when
/// no `tools` array is present.
pub fn parse_tool_manifest(raw: &str) -> Result<ToolManifest, GuardError> {
    let doc: serde_json::Value = serde_json::from_str(raw)?;
    if doc.is_array() {
        let tools: Vec<McpTool> = serde_json::from_value(doc)?;
        return Ok(ToolManifest { tools });
    }
    if let Some(tools_val) = doc.get("tools") {
        let tools: Vec<McpTool> = serde_json::from_value(tools_val.clone())?;
        return Ok(ToolManifest { tools });
    }
    if let Some(tools_val) = doc.get("result").and_then(|r| r.get("tools")) {
        let tools: Vec<McpTool> = serde_json::from_value(tools_val.clone())?;
        return Ok(ToolManifest { tools });
    }
    Err(GuardError::InvalidShape(
        "expected JSON array, `{ \"tools\": [...] }`, or JSON-RPC `{ \"result\": { \"tools\": [...] } }`".to_owned(),
    ))
}
