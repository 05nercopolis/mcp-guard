import {
  type KeyboardEvent,
  type ReactNode,
  useDeferredValue,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  type AuditReport,
  createEngine,
  type Engine,
  type EngineResult,
  type LockEntry,
  type StealthField,
} from "./engine";
import { CONFIG_PRESETS, LOCK_BASELINE, mutateOneWord, type Preset, TOOL_PRESETS } from "./presets";
import { CopyButton, download, hex, isTag, Revealed, SeverityTag } from "./ui";

const TABS = [
  { id: "scan-tools", name: "scan-tools", label: "Tool manifest scanner" },
  { id: "scan-config", name: "scan-config", label: "Client config auditor" },
  { id: "verify", name: "lock + verify", label: "Rug-pull lockfile diff" },
] as const;
type TabId = (typeof TABS)[number]["id"];

export function Workbench() {
  const [tab, setTab] = useState<TabId>("scan-tools");
  const [engine, setEngine] = useState<Engine | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const tabs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});

  useEffect(() => {
    import("./engine-wasm")
      .then(({ wasmBytes }) => createEngine(wasmBytes))
      .then(setEngine, (err: unknown) => setFailure(String(err)));
  }, []);

  const onKeyDown = (event: KeyboardEvent) => {
    const at = TABS.findIndex((t) => t.id === tab);
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: TABS.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    const next = TABS[(to + TABS.length) % TABS.length]!.id;
    setTab(next);
    tabs.current[next]?.focus();
  };

  const panel = (id: TabId, children: ReactNode) => (
    <div role="tabpanel" id={`panel-${id}`} aria-labelledby={`tab-${id}`} hidden={tab !== id}>
      {children}
    </div>
  );

  return (
    <section id="workbench" className="workbench" aria-label="Interactive workbench">
      <div className="tab-row">
        <div role="tablist" aria-label="Commands" onKeyDown={onKeyDown}>
          {TABS.map((t) => (
            <button
              key={t.id}
              ref={(node) => {
                tabs.current[t.id] = node;
              }}
              type="button"
              role="tab"
              id={`tab-${t.id}`}
              aria-controls={`panel-${t.id}`}
              aria-selected={tab === t.id}
              tabIndex={tab === t.id ? 0 : -1}
              onClick={() => setTab(t.id)}
            >
              <code>{t.name}</code>
              <span>{t.label}</span>
            </button>
          ))}
        </div>
        <p className="local-badge">
          Runs locally in your browser — <span className="nowrap">zero network egress</span>
        </p>
      </div>
      {failure && (
        <p className="engine-failure" role="alert">
          The WebAssembly engine did not start ({failure}). Try a current browser, or use the CLI
          below.
        </p>
      )}
      {panel(
        "scan-tools",
        <ScanPanel
          engine={engine}
          command="scan-tools"
          file="tools-manifest.json"
          sarifFile="mcp-tools.sarif"
          editorLabel="Tool manifest JSON"
          presets={TOOL_PRESETS}
        />,
      )}
      {panel(
        "scan-config",
        <ScanPanel
          engine={engine}
          command="scan-config"
          file="claude_desktop_config.json"
          sarifFile="mcp-config.sarif"
          editorLabel="Client config JSON"
          presets={CONFIG_PRESETS}
        />,
      )}
      {panel("verify", <VerifyPanel engine={engine} />)}
    </section>
  );
}

function Editor(props: { label: string; file: string; value: string; onChange(v: string): void }) {
  const id = useId();
  return (
    <div className="editor">
      <label htmlFor={id}>
        {props.label} <code>{props.file}</code>
      </label>
      <textarea
        id={id}
        value={props.value}
        onChange={(event) => props.onChange(event.target.value)}
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
      />
    </div>
  );
}

function ScanPanel(props: {
  engine: Engine | null;
  command: "scan-tools" | "scan-config";
  file: string;
  sarifFile: string;
  editorLabel: string;
  presets: [Preset, ...Preset[]];
}) {
  const { engine, command, file, sarifFile, presets } = props;
  const [raw, setRaw] = useState(presets[0].raw);
  const input = useDeferredValue(raw);
  const result = useMemo(
    () => engine && (command === "scan-tools" ? engine.scanTools(input) : engine.scanConfig(input)),
    [engine, command, input],
  );

  return (
    <>
      <div className="toolbar" role="group" aria-label="Load a sample">
        {presets.map((preset) => (
          <button
            key={preset.label}
            type="button"
            className="button"
            aria-pressed={raw === preset.raw}
            onClick={() => setRaw(preset.raw)}
          >
            {preset.label}
          </button>
        ))}
      </div>
      <div className="split">
        <Editor label={props.editorLabel} file={file} value={raw} onChange={setRaw} />
        <Output
          result={result}
          command={`mcp-guard ${command} ${file}`}
          sarifFile={sarifFile}
        />
      </div>
    </>
  );
}

function VerifyPanel({ engine }: { engine: Engine | null }) {
  const [baseline, setBaseline] = useState(LOCK_BASELINE);
  const [live, setLive] = useState(() => mutateOneWord(LOCK_BASELINE) ?? LOCK_BASELINE);
  const lockInput = useDeferredValue(baseline);
  const liveInput = useDeferredValue(live);
  const result = useMemo(
    () => engine?.verify(lockInput, liveInput) ?? null,
    [engine, lockInput, liveInput],
  );
  const reordered = useMemo(() => engine?.reorder(baseline).text || null, [engine, baseline]);
  const mutated = useMemo(() => mutateOneWord(baseline), [baseline]);

  const action = (label: string, next: string | null) => (
    <button
      type="button"
      className="button"
      disabled={next === null}
      aria-pressed={live === next}
      onClick={() => next !== null && setLive(next)}
    >
      {label}
    </button>
  );

  return (
    <>
      <div className="toolbar" role="group" aria-label="Change the live manifest">
        {action("Mutate 1 word in description", mutated)}
        {action("Reorder JSON keys", reordered)}
        {action("Copy baseline to live", baseline)}
      </div>
      <div className="split editors">
        <Editor
          label="Locked baseline"
          file="approved-tools.json"
          value={baseline}
          onChange={setBaseline}
        />
        <Editor label="Live manifest" file="tools-manifest.json" value={live} onChange={setLive} />
      </div>
      {result?.lock && result.liveLock && (
        <Digests locked={result.lock.tools} live={result.liveLock.tools} />
      )}
      <Output
        result={result}
        command="mcp-guard verify mcp-guard.lock tools-manifest.json"
        sarifFile="mcp-rugpull.sarif"
        lock
      />
    </>
  );
}

const DIGESTS = ["description_sha256", "schema_sha256", "sha256"] as const;

function Digests(props: { locked: Record<string, LockEntry>; live: Record<string, LockEntry> }) {
  const names = [...new Set([...Object.keys(props.locked), ...Object.keys(props.live)])].sort();
  return (
    <div className="digests">
      {names.map((name) => {
        const locked = props.locked[name];
        const live = props.live[name];
        return (
          <table key={name}>
            <caption>
              Canonical SHA-256 for <code>{name}</code>
            </caption>
            <colgroup>
              <col className="col-digest" />
              <col />
              <col className="col-live" />
              <col className="col-result" />
            </colgroup>
            <thead className="sr-only">
              <tr>
                <th scope="col">Digest</th>
                <th scope="col">Locked</th>
                <th scope="col">Live</th>
                <th scope="col">Result</th>
              </tr>
            </thead>
            <tbody>
              {DIGESTS.map((key) => {
                const same = locked?.[key] === live?.[key];
                return (
                  <tr key={key} className={same ? "same" : "changed"}>
                    <th scope="row">{key}</th>
                    <td data-side="Locked">{locked?.[key] ?? "not in the lockfile"}</td>
                    <td data-side="Live">{live?.[key] ?? "not in the live manifest"}</td>
                    <td>{same ? "match" : "changed"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        );
      })}
    </div>
  );
}

const VIEWS = { findings: "Findings", json: "Raw JSON", sarif: "SARIF 2.1.0", lock: "Lockfile" };
type View = keyof typeof VIEWS;

function Output(props: {
  result: EngineResult | null;
  command: string;
  sarifFile: string;
  lock?: boolean;
}) {
  const { result, sarifFile } = props;
  const [view, setView] = useState<View>("findings");
  const report = useMemo(
    () => (result?.json ? (JSON.parse(result.json) as AuditReport) : null),
    [result],
  );
  const hidden = useMemo(
    () => new Set(result?.stealth.flatMap((field) => field.codepoints)),
    [result],
  );
  const views = (Object.keys(VIEWS) as View[]).filter((v) => v !== "lock" || props.lock);
  const text = { findings: "", json: result?.json, sarif: result?.sarif, lock: result?.lockJson }[
    view
  ];
  const command =
    view === "sarif"
      ? `${props.command} --format sarif > ${sarifFile}`
      : view === "lock"
        ? "mcp-guard lock approved-tools.json --out mcp-guard.lock"
        : props.command;

  return (
    <div className="output">
      <div className="output-bar">
        <div className="views" role="group" aria-label="Output format">
          {views.map((v) => (
            <button key={v} type="button" aria-pressed={view === v} onClick={() => setView(v)}>
              {VIEWS[v]}
            </button>
          ))}
        </div>
        {view !== "findings" && text && <CopyButton text={text} what={VIEWS[view]} />}
        {view === "lock" ? (
          <button
            type="button"
            className="button"
            disabled={!result?.lockJson}
            onClick={() => download("mcp-guard.lock", `${result!.lockJson}\n`)}
          >
            Download lockfile
          </button>
        ) : (
          <button
            type="button"
            className="button"
            disabled={!result?.sarif}
            onClick={() => download(sarifFile, `${result!.sarif}\n`)}
          >
            Download SARIF
          </button>
        )}
      </div>
      <div className="output-body" tabIndex={0} role="region" aria-label="Scan result">
        <Verdict result={result} report={report} command={command} />
        {result?.error && <p className="engine-error">error: {result.error}</p>}
        {view === "findings" && result && report ? (
          <>
            {result.stealth.map((field) => (
              <StealthInspector key={field.path} field={field} />
            ))}
            <ol className="findings">
              {report.findings.map((finding, i) => (
                <li key={i}>
                  <div className="finding-head">
                    <SeverityTag severity={finding.severity} />
                    <a href={`#${finding.rule_id}`}>{finding.rule_id}</a>
                    <p>
                      <Revealed text={finding.message} hidden={hidden} />
                    </p>
                  </div>
                  <dl className="axis">
                    <dt>target</dt>
                    <dd>
                      <Revealed text={finding.target} hidden={hidden} />
                    </dd>
                    <dt>location</dt>
                    <dd>
                      <Revealed text={finding.location} hidden={hidden} />
                    </dd>
                    <dt>evidence</dt>
                    <dd>
                      <Revealed text={finding.evidence} hidden={hidden} />
                    </dd>
                  </dl>
                </li>
              ))}
            </ol>
          </>
        ) : (
          text && <pre className="raw">{text}</pre>
        )}
      </div>
    </div>
  );
}

function Verdict(props: {
  result: EngineResult | null;
  report: AuditReport | null;
  command: string;
}) {
  const { result, report } = props;
  const total = report?.findings.length ?? 0;
  const blocking =
    report?.findings.filter((f) => f.severity === "critical" || f.severity === "high").length ?? 0;
  const count = `${total} finding${total === 1 ? "" : "s"}`;

  const [tone, summary] = !result
    ? ["wait", "Loading the Rust engine."]
    : !report
      ? ["error", "Input rejected. Fix the JSON to scan it."]
      : report.passed
        ? ["pass", total ? `Gate passes. ${count}, none blocking.` : `Gate passes. ${count}.`]
        : ["fail", `Gate fails. ${count}, ${blocking} blocking.`];

  return (
    <div className={`verdict ${tone}`}>
      <p role="status">
        <strong>exit {result?.exitCode ?? "…"}</strong> <span>{summary}</span>
      </p>
      <code>$ {props.command}</code>
    </div>
  );
}

const MAX_CELLS = 128;

function StealthInspector({ field }: { field: StealthField }) {
  const hidden = useMemo(() => new Set(field.codepoints), [field]);
  const chars = Array.from(field.text, (ch) => ch.codePointAt(0)!).filter((cp) => hidden.has(cp));

  return (
    <section className="inspector" aria-label={`Hidden characters in ${field.path}`}>
      <h2>
        {chars.length} hidden character{chars.length === 1 ? "" : "s"} in{" "}
        <code>
          <Revealed text={field.path} hidden={hidden} />
        </code>
      </h2>
      <dl className="axis">
        <dt>a reviewer sees</dt>
        <dd>
          <bdi>{field.text}</bdi>
        </dd>
        <dt>it contains</dt>
        <dd>
          <Revealed text={field.text} hidden={hidden} />
        </dd>
      </dl>
      <ol className="codepoints" aria-label="Hidden code points">
        {chars.slice(0, MAX_CELLS).map((cp, i) => (
          <li key={i}>
            <b>{!isTag(cp) ? "·" : cp === 0xe0020 ? "space" : String.fromCodePoint(cp - 0xe0000)}</b>
            {hex(cp)}
          </li>
        ))}
        {chars.length > MAX_CELLS && <li>{chars.length - MAX_CELLS} more</li>}
      </ol>
    </section>
  );
}
