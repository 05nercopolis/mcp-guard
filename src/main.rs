//! Command-line interface for `mcp-guard`.

use std::env;
use std::fs;
use std::process::ExitCode;

use mcp_guard::{
    AuditReport, ToolLockfile, audit_config_json, audit_tools, compute_tool_lock,
    parse_tool_manifest, report_to_sarif, verify_against_lock,
};

const USAGE: &str = "\
mcp-guard - Static security auditor and rug-pull lockfile verifier for MCP

USAGE:
    mcp-guard scan-tools <manifest.json> [--format json|sarif]
    mcp-guard scan-config <config.json> [--format json|sarif]
    mcp-guard lock <manifest.json> [--out <path>]
    mcp-guard verify <lockfile.json> <manifest.json> [--format json|sarif]
    mcp-guard --help | -h | help
    mcp-guard --version | -V

EXIT CODES:
    0    Audit passed, lockfile generated, or help/version displayed
    1    Blocking security findings detected (High or Critical)
    2    Invalid arguments, I/O failure, or malformed JSON
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Sarif,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    ScanTools {
        manifest_path: String,
        format: OutputFormat,
    },
    ScanConfig {
        config_path: String,
        format: OutputFormat,
    },
    Lock {
        manifest_path: String,
        out_path: Option<String>,
    },
    Verify {
        lock_path: String,
        manifest_path: String,
        format: OutputFormat,
    },
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let command = match parse_args(&args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match run_command(command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Err("missing command (run `mcp-guard --help` for usage)".to_owned());
    };

    match first.as_str() {
        "--help" | "-h" | "help" => Ok(Command::Help),
        "--version" | "-V" => Ok(Command::Version),
        "scan-tools" => parse_scan_tools_args(&args[1..]),
        "scan-config" => parse_scan_config_args(&args[1..]),
        "lock" => parse_lock_args(&args[1..]),
        "verify" => parse_verify_args(&args[1..]),
        other => Err(format!(
            "unknown command `{other}` (run `mcp-guard --help` for usage)"
        )),
    }
}

fn parse_format_value(raw: &str) -> Result<OutputFormat, String> {
    match raw {
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        other => Err(format!(
            "unsupported format `{other}` (expected `json` or `sarif`)"
        )),
    }
}

fn parse_positionals_and_format(
    args: &[String],
    expected_count: usize,
    usage: &str,
) -> Result<Option<(Vec<String>, OutputFormat)>, String> {
    let mut positionals = Vec::new();
    let mut format: Option<OutputFormat> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--" {
            positionals.extend(args[idx + 1..].iter().cloned());
            break;
        }
        if arg == "--help" || arg == "-h" {
            return Ok(None);
        }
        if arg == "--format" {
            if format.is_some() {
                return Err("duplicate `--format` option".to_owned());
            }
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for `--format` (expected `json` or `sarif`)".to_owned());
            };
            format = Some(parse_format_value(val)?);
            idx += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--format=") {
            if format.is_some() {
                return Err("duplicate `--format` option".to_owned());
            }
            format = Some(parse_format_value(val)?);
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option `{arg}` (usage: {usage})"));
        }
        positionals.push(arg.clone());
        idx += 1;
    }

    if positionals.len() != expected_count {
        return Err(format!("invalid arguments (usage: {usage})"));
    }

    Ok(Some((positionals, format.unwrap_or(OutputFormat::Json))))
}

fn parse_scan_tools_args(args: &[String]) -> Result<Command, String> {
    const SUB_USAGE: &str = "mcp-guard scan-tools <manifest.json> [--format json|sarif]";
    let Some((positionals, format)) = parse_positionals_and_format(args, 1, SUB_USAGE)? else {
        return Ok(Command::Help);
    };
    let Some(manifest_path) = positionals.into_iter().next() else {
        return Err(format!("invalid arguments (usage: {SUB_USAGE})"));
    };
    Ok(Command::ScanTools {
        manifest_path,
        format,
    })
}

fn parse_scan_config_args(args: &[String]) -> Result<Command, String> {
    const SUB_USAGE: &str = "mcp-guard scan-config <config.json> [--format json|sarif]";
    let Some((positionals, format)) = parse_positionals_and_format(args, 1, SUB_USAGE)? else {
        return Ok(Command::Help);
    };
    let Some(config_path) = positionals.into_iter().next() else {
        return Err(format!("invalid arguments (usage: {SUB_USAGE})"));
    };
    Ok(Command::ScanConfig {
        config_path,
        format,
    })
}

fn parse_verify_args(args: &[String]) -> Result<Command, String> {
    const SUB_USAGE: &str =
        "mcp-guard verify <lockfile.json> <manifest.json> [--format json|sarif]";
    let Some((positionals, format)) = parse_positionals_and_format(args, 2, SUB_USAGE)? else {
        return Ok(Command::Help);
    };
    let mut iter = positionals.into_iter();
    let (Some(lock_path), Some(manifest_path)) = (iter.next(), iter.next()) else {
        return Err(format!("invalid arguments (usage: {SUB_USAGE})"));
    };
    Ok(Command::Verify {
        lock_path,
        manifest_path,
        format,
    })
}

fn parse_lock_args(args: &[String]) -> Result<Command, String> {
    const SUB_USAGE: &str = "mcp-guard lock <manifest.json> [--out <path>]";
    let mut positionals = Vec::new();
    let mut out_path: Option<String> = None;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "--" {
            positionals.extend(args[idx + 1..].iter().cloned());
            break;
        }
        if arg == "--help" || arg == "-h" {
            return Ok(Command::Help);
        }
        if arg == "--out" {
            if out_path.is_some() {
                return Err("duplicate `--out` option".to_owned());
            }
            let Some(val) = args.get(idx + 1) else {
                return Err("missing value for `--out`".to_owned());
            };
            out_path = Some(val.clone());
            idx += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--out=") {
            if out_path.is_some() {
                return Err("duplicate `--out` option".to_owned());
            }
            if val.is_empty() {
                return Err("missing value for `--out`".to_owned());
            }
            out_path = Some(val.to_owned());
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option `{arg}` (usage: {SUB_USAGE})"));
        }
        positionals.push(arg.clone());
        idx += 1;
    }

    if positionals.len() != 1 {
        return Err(format!("invalid arguments (usage: {SUB_USAGE})"));
    }
    let Some(manifest_path) = positionals.into_iter().next() else {
        return Err(format!("invalid arguments (usage: {SUB_USAGE})"));
    };
    Ok(Command::Lock {
        manifest_path,
        out_path,
    })
}

fn read_text_file(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed to read `{path}`: {err}"))
}

fn emit_report(report: &AuditReport, format: OutputFormat) -> Result<ExitCode, String> {
    let rendered = match format {
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|err| format!("failed to serialize report: {err}"))?,
        OutputFormat::Sarif => serde_json::to_string_pretty(&report_to_sarif(report))
            .map_err(|err| format!("failed to serialize SARIF report: {err}"))?,
    };
    println!("{rendered}");
    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

fn run_command(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Help => {
            print!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("mcp-guard {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::ScanTools {
            manifest_path,
            format,
        } => {
            let raw = read_text_file(&manifest_path)?;
            let manifest = parse_tool_manifest(&raw)
                .map_err(|err| format!("failed to parse manifest `{manifest_path}`: {err}"))?;
            let report = audit_tools(&manifest);
            emit_report(&report, format)
        }
        Command::ScanConfig {
            config_path,
            format,
        } => {
            let raw = read_text_file(&config_path)?;
            let report = audit_config_json(&raw)
                .map_err(|err| format!("failed to audit config `{config_path}`: {err}"))?;
            emit_report(&report, format)
        }
        Command::Lock {
            manifest_path,
            out_path,
        } => {
            let raw = read_text_file(&manifest_path)?;
            let manifest = parse_tool_manifest(&raw)
                .map_err(|err| format!("failed to parse manifest `{manifest_path}`: {err}"))?;
            let lock = compute_tool_lock(&manifest);
            let rendered = serde_json::to_string_pretty(&lock)
                .map_err(|err| format!("failed to serialize lockfile: {err}"))?;
            if let Some(path) = out_path {
                fs::write(&path, format!("{rendered}\n"))
                    .map_err(|err| format!("failed to write lockfile `{path}`: {err}"))?;
            } else {
                println!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            lock_path,
            manifest_path,
            format,
        } => {
            let lock_raw = read_text_file(&lock_path)?;
            let lock: ToolLockfile = serde_json::from_str(&lock_raw)
                .map_err(|err| format!("failed to parse lockfile `{lock_path}`: {err}"))?;
            let manifest_raw = read_text_file(&manifest_path)?;
            let manifest = parse_tool_manifest(&manifest_raw)
                .map_err(|err| format!("failed to parse manifest `{manifest_path}`: {err}"))?;
            let report = verify_against_lock(&lock, &manifest);
            emit_report(&report, format)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, OutputFormat, parse_args};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn parses_help_and_version_flags() {
        assert_eq!(parse_args(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["-h"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["help"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(parse_args(&args(&["-V"])), Ok(Command::Version));
    }

    #[test]
    fn parses_scan_lock_and_verify_subcommands() {
        assert_eq!(
            parse_args(&args(&["scan-tools", "tools.json", "--format", "sarif"])),
            Ok(Command::ScanTools {
                manifest_path: "tools.json".to_owned(),
                format: OutputFormat::Sarif,
            })
        );
        assert_eq!(
            parse_args(&args(&["scan-config", "mcp.json"])),
            Ok(Command::ScanConfig {
                config_path: "mcp.json".to_owned(),
                format: OutputFormat::Json,
            })
        );
        assert_eq!(
            parse_args(&args(&["lock", "tools.json", "--out", "mcp-guard.lock"])),
            Ok(Command::Lock {
                manifest_path: "tools.json".to_owned(),
                out_path: Some("mcp-guard.lock".to_owned()),
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "verify",
                "mcp-guard.lock",
                "tools.json",
                "--format=sarif"
            ])),
            Ok(Command::Verify {
                lock_path: "mcp-guard.lock".to_owned(),
                manifest_path: "tools.json".to_owned(),
                format: OutputFormat::Sarif,
            })
        );
    }

    #[test]
    fn rejects_invalid_args() {
        assert!(parse_args(&args(&[])).is_err());
        assert!(parse_args(&args(&["unknown"])).is_err());
        assert!(parse_args(&args(&["scan-tools"])).is_err());
        assert!(parse_args(&args(&["scan-tools", "a.json", "--format", "xml"])).is_err());
        assert!(parse_args(&args(&["lock", "a.json", "--out"])).is_err());
        assert!(parse_args(&args(&["verify", "only_one.json"])).is_err());
    }
}
