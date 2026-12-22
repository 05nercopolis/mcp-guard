//! Browser wrapper around the `mcp-guard` crate.
//!
//! The page writes a UTF-8 JSON request into [`reserve`]d memory, calls [`call`], then reads the
//! JSON response from [`output`]. All audit logic, messages and digests come from `mcp_guard`.

use std::cell::RefCell;
use std::collections::BTreeSet;

use mcp_guard::{
    AuditReport, GuardError, ToolLockfile, audit_config_json, audit_tools, compute_tool_lock,
    decode_unicode_tags, parse_tool_manifest, report_to_sarif, scan_unicode_stealth,
    verify_against_lock,
};
use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn reserve(len: usize) -> *mut u8 {
    BUFFER.with_borrow_mut(|buf| {
        buf.clear();
        buf.resize(len, 0);
        buf.as_mut_ptr()
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn call() -> usize {
    let input = BUFFER.take();
    let response = match serde_json::from_slice::<Request>(&input) {
        Ok(request) => handle(&request),
        Err(err) => Response::failure(format!("invalid engine request: {err}")),
    };
    let bytes = serde_json::to_vec(&response).unwrap_or_default();
    let len = bytes.len();
    BUFFER.set(bytes);
    len
}

#[unsafe(no_mangle)]
pub extern "C" fn output() -> *const u8 {
    BUFFER.with_borrow(Vec::as_ptr)
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    ScanTools { raw: String },
    ScanConfig { raw: String },
    Verify { baseline: String, live: String },
    Reorder { raw: String },
}

/// Mirrors what the CLI prints for each `--format`, plus its exit code.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct Response {
    exit_code: u8,
    error: Option<String>,
    json: String,
    sarif: String,
    stealth: Vec<StealthField>,
    lock: Option<ToolLockfile>,
    lock_json: String,
    live_lock: Option<ToolLockfile>,
    text: String,
}

#[derive(Serialize)]
struct StealthField {
    path: String,
    text: String,
    decoded: Option<String>,
    codepoints: BTreeSet<u32>,
}

impl Response {
    fn failure(error: String) -> Self {
        Self {
            exit_code: 2,
            error: Some(error),
            ..Self::default()
        }
    }

    fn from_report(report: &AuditReport) -> Self {
        Self {
            exit_code: u8::from(!report.passed),
            json: pretty(report),
            sarif: pretty(&report_to_sarif(report)),
            ..Self::default()
        }
    }
}

fn pretty<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

fn handle(request: &Request) -> Response {
    match request {
        Request::ScanTools { raw } => match parse_tool_manifest(raw) {
            Ok(manifest) => Response {
                stealth: stealth_fields(raw),
                ..Response::from_report(&audit_tools(&manifest))
            },
            Err(err) => manifest_failure("tools-manifest.json", &err),
        },
        Request::ScanConfig { raw } => match audit_config_json(raw) {
            Ok(report) => Response {
                stealth: stealth_fields(raw),
                ..Response::from_report(&report)
            },
            Err(err) => Response::failure(format!(
                "failed to audit config `claude_desktop_config.json`: {err}"
            )),
        },
        Request::Verify { baseline, live } => verify(baseline, live),
        Request::Reorder { raw } => match serde_json::from_str::<Value>(raw) {
            Ok(value) => Response {
                text: pretty(&ReverseKeys(&value)),
                ..Response::default()
            },
            Err(err) => Response::failure(err.to_string()),
        },
    }
}

fn verify(baseline: &str, live: &str) -> Response {
    let lock = match parse_tool_manifest(baseline) {
        Ok(manifest) => compute_tool_lock(&manifest),
        Err(err) => return manifest_failure("approved-tools.json", &err),
    };
    let live = match parse_tool_manifest(live) {
        Ok(manifest) => manifest,
        Err(err) => return manifest_failure("tools-manifest.json", &err),
    };
    Response {
        lock_json: pretty(&lock),
        live_lock: Some(compute_tool_lock(&live)),
        ..Response {
            lock: Some(lock.clone()),
            ..Response::from_report(&verify_against_lock(&lock, &live))
        }
    }
}

fn manifest_failure(file: &str, err: &GuardError) -> Response {
    Response::failure(format!("failed to parse manifest `{file}`: {err}"))
}

fn stealth_fields(raw: &str) -> Vec<StealthField> {
    let mut fields = Vec::new();
    if let Ok(value) = serde_json::from_str::<Value>(raw) {
        collect_stealth(&value, "", &mut fields);
    }
    fields
}

fn collect_stealth(value: &Value, path: &str, out: &mut Vec<StealthField>) {
    match value {
        Value::String(text) => push_stealth(text, path, out),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_stealth(item, &format!("{path}[{idx}]"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                push_stealth(key, &format!("{child} (key)"), out);
                collect_stealth(item, &child, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn push_stealth(text: &str, path: &str, out: &mut Vec<StealthField>) {
    let hits = scan_unicode_stealth(text);
    if !hits.is_empty() {
        out.push(StealthField {
            path: path.to_owned(),
            text: text.to_owned(),
            decoded: decode_unicode_tags(text),
            codepoints: hits.iter().map(|hit| hit.codepoint).collect(),
        });
    }
}

/// Serializes a value with every object's keys in reverse order. Done here rather than in
/// JavaScript so number literals such as `1.0` survive unchanged.
struct ReverseKeys<'a>(&'a Value);

impl Serialize for ReverseKeys<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&ReverseKeys(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let mut out = serializer.serialize_map(Some(map.len()))?;
                for (key, item) in map.iter().rev() {
                    out.serialize_entry(key, &ReverseKeys(item))?;
                }
                out.end()
            }
            other => other.serialize(serializer),
        }
    }
}
