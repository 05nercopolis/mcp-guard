import { readdirSync, readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { CLI_BLOCKS, CRATE, CVD_TARGETS, EXIT_CODES, RULES, STRIDE } from "../src/content";

const url = (path: string) => new URL(`../../${path}`, import.meta.url);
const repo = (path: string) => readFileSync(url(path), "utf8").replaceAll("\r\n", "\n");
const readme = repo("README.md");
const security = repo("SECURITY.md");
const cargo = repo("Cargo.toml");

test("rule catalog matches the README table row for row", () => {
  const rows = readme.split("\n").filter((line) => line.startsWith("| `MCP-"));
  const title = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
  expect(rows).toHaveLength(16);
  expect(
    RULES.map(
      (r) =>
        `| \`${r.id}\` | ${title(r.severity)} | \`${r.level}\` | ${r.target} | ${r.summary} |`,
    ),
  ).toEqual(rows);
});

test("rule IDs and marker counts match the Rust source", () => {
  const poisoning = repo("src/tool_poisoning.rs");
  const source = [poisoning, repo("src/config_audit.rs"), repo("src/lockfile.rs")].join("\n");
  const emitted = source.match(/rule_id: "MCP-[A-Z]+-\d{3}"/g);
  expect(new Set(emitted)).toEqual(new Set(RULES.map((r) => `rule_id: "${r.id}"`)));

  const entries = (name: string) =>
    poisoning
      .split(`const ${name}: &[&str] = &[`)[1]
      ?.split("];")[0]
      ?.match(/"[^"]+"/g)?.length;
  expect(entries("PROMPT_INJECTION_MARKERS")).toBe(16);
  expect(entries("SENSITIVE_FILE_INDICATORS")).toBe(14);
});

test("STRIDE table and response targets match SECURITY.md", () => {
  const rows = security.split("\n").filter((line) => line.startsWith("| **"));
  expect(
    STRIDE.map((s) => `| **${s.threat}** | ${s.vector} | ${s.control} | ${s.caller} |`),
  ).toEqual(rows);
  for (const [name, target] of CVD_TARGETS) expect(security).toContain(`**${name}:** ${target}`);
});

test("CLI blocks and exit codes match the README", () => {
  for (const block of CLI_BLOCKS) expect(readme).toContain(block.code);
  for (const [code, text] of EXIT_CODES) expect(readme).toContain(`- \`${code}\`: ${text}`);
});

test("crate badges match Cargo.toml and the real test count", () => {
  expect(cargo).toContain(`version = "${CRATE.version}"`);
  expect(cargo).toContain(`license = "${CRATE.license}"`);
  expect(cargo).toContain(`unsafe_code = "${CRATE.unsafeCode}"`);
  const count = ["src", "tests"]
    .flatMap((dir) => readdirSync(url(dir)).map((name) => `${dir}/${name}`))
    .reduce((sum, file) => sum + (repo(file).match(/#\[test\]/g)?.length ?? 0), 0);
  expect(count).toBe(CRATE.tests);
});
