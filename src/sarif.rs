//! `SARIF` 2.1.0 report serialization for CI security gates and GitHub Code Scanning.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::{AuditReport, Finding, Severity};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "mcp-guard";
const TOOL_INFO_URI: &str = "https://github.com/05nercopolis/mcp-guard";

/// Converts an [`AuditReport`] into a `SARIF` 2.1.0 `JSON` [`Value`].
#[must_use]
pub fn report_to_sarif(report: &AuditReport) -> Value {
    let rules = build_rules(&report.findings);
    let results: Vec<Value> = report.findings.iter().map(build_result).collect();

    let mut driver = Map::new();
    driver.insert("name".to_owned(), Value::String(TOOL_NAME.to_owned()));
    driver.insert(
        "version".to_owned(),
        Value::String(env!("CARGO_PKG_VERSION").to_owned()),
    );
    driver.insert(
        "informationUri".to_owned(),
        Value::String(TOOL_INFO_URI.to_owned()),
    );
    driver.insert("rules".to_owned(), Value::Array(rules));

    let mut tool = Map::new();
    tool.insert("driver".to_owned(), Value::Object(driver));

    let mut run = Map::new();
    run.insert("tool".to_owned(), Value::Object(tool));
    run.insert("results".to_owned(), Value::Array(results));

    let mut root = Map::new();
    root.insert("$schema".to_owned(), Value::String(SARIF_SCHEMA.to_owned()));
    root.insert(
        "version".to_owned(),
        Value::String(SARIF_VERSION.to_owned()),
    );
    root.insert("runs".to_owned(), Value::Array(vec![Value::Object(run)]));
    Value::Object(root)
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn rule_short_description<'a>(rule_id: &'a str, fallback: &'a str) -> &'a str {
    match rule_id {
        "MCP-RUG-001" => "MCP tool description mutated relative to lockfile",
        "MCP-RUG-002" => "MCP tool schema or annotations mutated relative to lockfile",
        "MCP-RUG-003" => "Unpinned MCP tool added to live manifest",
        "MCP-RUG-004" => "Locked MCP tool missing from live manifest",
        _ if !fallback.is_empty() => fallback,
        _ => rule_id,
    }
}

fn build_rules(findings: &[Finding]) -> Vec<Value> {
    let mut by_id: BTreeMap<&str, (Severity, &str)> = BTreeMap::new();
    for finding in findings {
        by_id
            .entry(finding.rule_id.as_str())
            .and_modify(|(sev, _)| {
                if finding.severity > *sev {
                    *sev = finding.severity;
                }
            })
            .or_insert((finding.severity, finding.message.as_str()));
    }

    by_id
        .into_iter()
        .map(|(rule_id, (severity, fallback))| {
            let description = rule_short_description(rule_id, fallback);

            let mut short_desc = Map::new();
            short_desc.insert("text".to_owned(), Value::String(description.to_owned()));

            let mut default_config = Map::new();
            default_config.insert(
                "level".to_owned(),
                Value::String(severity.as_sarif_level().to_owned()),
            );

            let mut rule = Map::new();
            rule.insert("id".to_owned(), Value::String(rule_id.to_owned()));
            rule.insert("shortDescription".to_owned(), Value::Object(short_desc));
            rule.insert(
                "defaultConfiguration".to_owned(),
                Value::Object(default_config),
            );
            Value::Object(rule)
        })
        .collect()
}

fn build_result(finding: &Finding) -> Value {
    let mut message = Map::new();
    message.insert("text".to_owned(), Value::String(finding.message.clone()));

    let mut artifact_location = Map::new();
    artifact_location.insert("uri".to_owned(), Value::String(finding.target.clone()));

    let mut physical_location = Map::new();
    physical_location.insert(
        "artifactLocation".to_owned(),
        Value::Object(artifact_location),
    );

    let mut logical_location = Map::new();
    logical_location.insert(
        "fullyQualifiedName".to_owned(),
        Value::String(finding.location.clone()),
    );

    let mut location = Map::new();
    location.insert(
        "physicalLocation".to_owned(),
        Value::Object(physical_location),
    );
    location.insert(
        "logicalLocations".to_owned(),
        Value::Array(vec![Value::Object(logical_location)]),
    );

    let mut properties = Map::new();
    properties.insert(
        "severity".to_owned(),
        Value::String(severity_label(finding.severity).to_owned()),
    );
    properties.insert(
        "evidence".to_owned(),
        Value::String(finding.evidence.clone()),
    );

    let mut result = Map::new();
    result.insert("ruleId".to_owned(), Value::String(finding.rule_id.clone()));
    result.insert(
        "level".to_owned(),
        Value::String(finding.severity.as_sarif_level().to_owned()),
    );
    result.insert("message".to_owned(), Value::Object(message));
    result.insert(
        "locations".to_owned(),
        Value::Array(vec![Value::Object(location)]),
    );
    result.insert("properties".to_owned(), Value::Object(properties));
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use super::report_to_sarif;
    use crate::{AuditReport, Finding, Severity};

    #[test]
    fn sarif_deduplicates_and_sorts_rules_and_maps_results() {
        let report = AuditReport::from_findings(
            "mcp_lockfile",
            vec![
                Finding {
                    rule_id: "MCP-RUG-003".to_owned(),
                    severity: Severity::High,
                    target: "new_tool".to_owned(),
                    location: "tools.new_tool".to_owned(),
                    message: "Unpinned tool added".to_owned(),
                    evidence: "live_sha256=abc".to_owned(),
                },
                Finding {
                    rule_id: "MCP-RUG-001".to_owned(),
                    severity: Severity::Critical,
                    target: "read_doc".to_owned(),
                    location: "tools.read_doc.description".to_owned(),
                    message: "Description changed".to_owned(),
                    evidence: "expected=a, actual=b".to_owned(),
                },
                Finding {
                    rule_id: "MCP-RUG-003".to_owned(),
                    severity: Severity::High,
                    target: "another_tool".to_owned(),
                    location: "tools.another_tool".to_owned(),
                    message: "Second unpinned tool added".to_owned(),
                    evidence: "live_sha256=def".to_owned(),
                },
            ],
        );

        let sarif = report_to_sarif(&report);
        assert_eq!(
            sarif["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(sarif["version"], "2.1.0");

        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], "mcp-guard");
        assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            driver["informationUri"],
            "https://github.com/05nercopolis/mcp-guard"
        );

        let rules = driver["rules"].as_array().expect("rules array");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "MCP-RUG-001");
        assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");
        assert_eq!(rules[1]["id"], "MCP-RUG-003");

        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("results array");
        assert_eq!(results.len(), 3);
        assert_eq!(results[1]["ruleId"], "MCP-RUG-001");
        assert_eq!(results[1]["level"], "error");
        assert_eq!(results[1]["message"]["text"], "Description changed");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "read_doc"
        );
        assert_eq!(
            results[1]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"],
            "tools.read_doc.description"
        );
        assert_eq!(results[1]["properties"]["severity"], "critical");
        assert_eq!(results[1]["properties"]["evidence"], "expected=a, actual=b");
    }

    #[test]
    fn sarif_handles_empty_report() {
        let report = AuditReport::from_findings("mcp_tools", Vec::new());
        let sarif = report_to_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            sarif["runs"][0]["results"].as_array().map(Vec::len),
            Some(0)
        );
    }
}
