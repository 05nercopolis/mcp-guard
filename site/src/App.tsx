import { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import {
  CLI_BLOCKS,
  CRATE,
  CVD_TARGETS,
  EXIT_CODES,
  INSTALL,
  REPO,
  REPORT_URL,
  RULES,
  SECURITY_MD,
  STRIDE,
  WORKFLOW,
} from "./content";
import type { Severity } from "./engine";
import { CodeBlock, SeverityTag, Text } from "./ui";
import { Workbench } from "./Workbench";

export function App() {
  return (
    <>
      <a className="skip-link" href="#workbench">
        Skip to the workbench
      </a>
      <Masthead />
      <main>
        <Workbench />
        <RuleCatalog />
        <CommandLine />
        <ThreatModel />
      </main>
      <Disclosure />
    </>
  );
}

function Masthead() {
  return (
    <header className="masthead">
      <nav aria-label="Main">
        <a href="#rules">Rules</a>
        <a href="#cli">CLI and CI</a>
        <a href="#threat-model">Threat model</a>
        <a href={SECURITY_MD}>SECURITY.md</a>
        <a href={REPO}>GitHub</a>
      </nav>
      <h1>mcp-guard</h1>
      <p className="thesis">
        A static auditor that reads MCP tool manifests and client configs offline, and pins every
        approved tool to a canonical SHA-256 digest so a silent rug-pull fails the build.
      </p>
      <dl className="axis">
        <dt>unsafe_code</dt>
        <dd>= "{CRATE.unsafeCode}"</dd>
        <dt>license</dt>
        <dd>{CRATE.license}</dd>
        <dt>reports</dt>
        <dd>SARIF 2.1.0</dd>
        <dt>version</dt>
        <dd>
          {CRATE.version}, {CRATE.tests} tests
        </dd>
      </dl>
    </header>
  );
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function RuleCatalog() {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const [linked, setLinked] = useState("");
  const needle = query.trim().toLowerCase();
  const rules = RULES.filter(
    (rule) =>
      (!severity || rule.severity === severity) &&
      Object.values(rule).join(" ").replaceAll("`", "").toLowerCase().includes(needle),
  );
  const clear = () => {
    setQuery("");
    setSeverity(null);
  };

  // Finding links point at rows that a filter may have removed.
  useEffect(() => {
    const show = () => {
      const id = location.hash.slice(1);
      if (!id.startsWith("MCP-")) return;
      flushSync(() => {
        clear();
        setLinked(id);
      });
      document.getElementById(id)?.scrollIntoView({ block: "center" });
    };
    show();
    addEventListener("hashchange", show);
    return () => removeEventListener("hashchange", show);
  }, []);

  return (
    <section id="rules" className="section" aria-labelledby="rules-title">
      <div className="rail">
        <h2 id="rules-title">Rule catalog</h2>
        <p>High and critical findings fail the gate. Medium and low are advisory.</p>
        <label htmlFor="rule-search">Search rules</label>
        <input
          id="rule-search"
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="readOnlyHint, npx, sha256"
          autoComplete="off"
        />
        <div className="filters" role="group" aria-label="Filter by severity">
          {SEVERITIES.map((s) => (
            <button
              key={s}
              type="button"
              className="button"
              aria-pressed={severity === s}
              onClick={() => setSeverity(severity === s ? null : s)}
            >
              {s} {RULES.filter((rule) => rule.severity === s).length}
            </button>
          ))}
        </div>
        <p role="status">
          Showing {rules.length} of {RULES.length} rules.
        </p>
      </div>
      {rules.length ? (
        <table className="ledger" role="table">
          <thead role="rowgroup">
            <tr role="row">
              <th role="columnheader" scope="col">
                Rule
              </th>
              <th role="columnheader" scope="col">
                Fires when
              </th>
              <th role="columnheader" scope="col">
                Why it matters
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            {rules.map((rule) => (
              <tr
                role="row"
                key={rule.id}
                id={rule.id}
                className={rule.id === linked ? "linked" : undefined}
              >
                <th role="rowheader" scope="row">
                  <code>{rule.id}</code>
                  <SeverityTag severity={rule.severity} />
                  <small>
                    {rule.target}, SARIF <code>{rule.level}</code>
                  </small>
                </th>
                <td role="cell" data-label="Fires when">
                  <strong>
                    <Text>{rule.summary}</Text>
                  </strong>
                  <p>
                    <Text>{rule.trigger}</Text>
                  </p>
                </td>
                <td role="cell" data-label="Why it matters">
                  <Text>{rule.defense}</Text>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="empty">
          <p>No rule matches those filters.</p>
          <button type="button" className="button" onClick={clear}>
            Clear filters
          </button>
        </div>
      )}
    </section>
  );
}

function CommandLine() {
  return (
    <section id="cli" className="section" aria-labelledby="cli-title">
      <div className="rail">
        <h2 id="cli-title">Command line and CI</h2>
        <p>
          The same Rust crate powers the workbench above and the command line. Every scan prints
          JSON unless you ask for SARIF.
        </p>
        <h3>Exit codes</h3>
        <dl className="axis exit-codes">
          {EXIT_CODES.map(([code, text]) => (
            <div key={code}>
              <dt>{code}</dt>
              <dd>
                <Text>{text}</Text>
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="commands">
        <article>
          <h3>Install</h3>
          <p>Builds from source with a stable Rust toolchain, 1.88 or newer.</p>
          <CodeBlock code={INSTALL} what="install command" />
        </article>
        {CLI_BLOCKS.map((block) => (
          <article key={block.command}>
            <h3>
              <code>{block.command}</code>
            </h3>
            <p>
              <Text>{block.text}</Text>
            </p>
            <CodeBlock code={block.code} what={`${block.command} commands`} />
          </article>
        ))}
        <article className="workflow">
          <h3>GitHub code scanning</h3>
          <p>
            Save as <code>.github/workflows/mcp-guard.yml</code>. Reports appear in the Security tab,
            and the last step fails the build on a blocking finding.
          </p>
          <CodeBlock code={WORKFLOW} what="GitHub Actions workflow" />
        </article>
      </div>
    </section>
  );
}

function ThreatModel() {
  return (
    <section id="threat-model" className="section" aria-labelledby="threat-title">
      <div className="rail">
        <h2 id="threat-title">STRIDE threat model</h2>
        <p>
          What mcp-guard controls, and what stays with you. Taken from{" "}
          <a href={SECURITY_MD}>SECURITY.md</a>.
        </p>
      </div>
      <table className="ledger stride" role="table">
        <thead role="rowgroup">
          <tr role="row">
            {["Threat", "MCP attack vector", "mcp-guard control", "Your responsibility"].map((h) => (
              <th role="columnheader" scope="col" key={h}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody role="rowgroup">
          {STRIDE.map((row) => (
            <tr role="row" key={row.threat}>
              <th role="rowheader" scope="row">
                {row.threat}
              </th>
              <td role="cell" data-label="MCP attack vector">
                <Text>{row.vector}</Text>
              </td>
              <td role="cell" data-label="mcp-guard control">
                <Text>{row.control}</Text>
              </td>
              <td role="cell" data-label="Your responsibility">
                <Text>{row.caller}</Text>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function Disclosure() {
  return (
    <footer className="section disclosure">
      <div className="rail">
        <h2>Report a vulnerability</h2>
      </div>
      <div className="disclosure-body">
        <div>
          <p>
            Found a detection bypass, a canonical-hashing collision or ambiguity, a parser crash or
            a SARIF escaping bug? Report it privately on GitHub. Include the affected version or
            commit, a minimal JSON input, the expected rule ID and what you saw.
          </p>
          <a className="button primary" href={REPORT_URL}>
            Open a private report
          </a>
        </div>
        <dl className="axis">
          {CVD_TARGETS.map(([name, target]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{target}</dd>
            </div>
          ))}
        </dl>
      </div>
      <p className="colophon">
        mcp-guard {CRATE.version}, {CRATE.license} license. <a href={REPO}>Source on GitHub</a>
      </p>
    </footer>
  );
}
