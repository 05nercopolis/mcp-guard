import { useEffect, useState } from "react";
import type { Severity } from "./engine";

/** Renders `backtick` spans as code. */
export function Text({ children }: { children: string }) {
  return children
    .split("`")
    .map((part, i) => (i % 2 ? <code key={i}>{part}</code> : <span key={i}>{part}</span>));
}

export function SeverityTag({ severity }: { severity: Severity }) {
  return <span className={`severity ${severity}`}>{severity}</span>;
}

export function CopyButton({ text, what }: { text: string; what: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const timer = setTimeout(() => setState("idle"), 2000);
    return () => clearTimeout(timer);
  }, [state]);

  return (
    <button
      type="button"
      className="button"
      onClick={() =>
        navigator.clipboard.writeText(text).then(
          () => setState("copied"),
          () => setState("failed"),
        )
      }
    >
      <span aria-live="polite">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy blocked" : "Copy"}
      </span>
      <span className="sr-only"> {what}</span>
    </button>
  );
}

export function CodeBlock({ code, what }: { code: string; what: string }) {
  return (
    <>
      <CopyButton text={code} what={what} />
      <pre tabIndex={0} role="group" aria-label={what}>
        {code}
      </pre>
    </>
  );
}

export function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const isTag = (cp: number) => cp >= 0xe0020 && cp <= 0xe007e;
export const hex = (cp: number) => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;

/** Prints text with every hidden character made visible: tags as ASCII, the rest as U+XXXX. */
export function Revealed({ text, hidden }: { text: string; hidden: ReadonlySet<number> }) {
  const runs: { hidden: boolean; text: string }[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    const isHidden = hidden.has(cp);
    const shown = !isHidden ? ch : isTag(cp) ? String.fromCodePoint(cp - 0xe0000) : hex(cp);
    const last = runs.at(-1);
    if (last?.hidden === isHidden) last.text += shown;
    else runs.push({ hidden: isHidden, text: shown });
  }
  return runs.map((run, i) =>
    run.hidden ? <mark key={i}>{run.text}</mark> : <span key={i}>{run.text}</span>,
  );
}
