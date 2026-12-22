export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Finding {
  rule_id: string;
  severity: Severity;
  target: string;
  location: string;
  message: string;
  evidence: string;
}

export interface AuditReport {
  target_kind: string;
  passed: boolean;
  findings: Finding[];
}

export interface LockEntry {
  name: string;
  sha256: string;
  description_sha256: string;
  schema_sha256: string;
}

export interface Lockfile {
  format_version: number;
  tools: Record<string, LockEntry>;
}

export interface StealthField {
  path: string;
  text: string;
  decoded: string | null;
  codepoints: number[];
}

export interface EngineResult {
  exitCode: 0 | 1 | 2;
  error: string | null;
  /** Exactly what `--format json` prints. */
  json: string;
  /** Exactly what `--format sarif` prints. */
  sarif: string;
  stealth: StealthField[];
  lock: Lockfile | null;
  /** Exactly what `lock` prints for the baseline manifest. */
  lockJson: string;
  liveLock: Lockfile | null;
  text: string;
}

type Request =
  | { op: "scan_tools" | "scan_config" | "reorder"; raw: string }
  | { op: "verify"; baseline: string; live: string };

export interface Engine {
  scanTools(raw: string): EngineResult;
  scanConfig(raw: string): EngineResult;
  verify(baseline: string, live: string): EngineResult;
  reorder(raw: string): EngineResult;
}

interface Exports {
  memory: WebAssembly.Memory;
  reserve(len: number): number;
  call(): number;
  output(): number;
}

export async function createEngine(bytes: BufferSource): Promise<Engine> {
  const module = await WebAssembly.compile(bytes);

  // A fresh instance per request: pasted secrets never outlive the call in WASM memory.
  const call = (request: Request): EngineResult => {
    const wasm = new WebAssembly.Instance(module).exports as unknown as Exports;
    const input = new TextEncoder().encode(JSON.stringify(request));
    const at = wasm.reserve(input.length);
    new Uint8Array(wasm.memory.buffer, at, input.length).set(input);
    const len = wasm.call();
    const out = new Uint8Array(wasm.memory.buffer, wasm.output(), len);
    return JSON.parse(new TextDecoder().decode(out)) as EngineResult;
  };

  // Input too big for WASM memory traps; report it instead of taking the page down.
  const run = (request: Request): EngineResult => {
    try {
      return call(request);
    } catch (err) {
      return {
        exitCode: 2,
        error: `the browser engine stopped: ${String(err)}`,
        json: "",
        sarif: "",
        stealth: [],
        lock: null,
        lockJson: "",
        liveLock: null,
        text: "",
      };
    }
  };

  return {
    scanTools: (raw) => run({ op: "scan_tools", raw: raw.toWellFormed() }),
    scanConfig: (raw) => run({ op: "scan_config", raw: raw.toWellFormed() }),
    verify: (baseline, live) =>
      run({ op: "verify", baseline: baseline.toWellFormed(), live: live.toWellFormed() }),
    reorder: (raw) => run({ op: "reorder", raw: raw.toWellFormed() }),
  };
}
