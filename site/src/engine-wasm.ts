import dataUrl from "../engine/target/wasm32-unknown-unknown/release/mcp_guard_site_engine.wasm?inline";

export const wasmBytes = Uint8Array.from(atob(dataUrl.slice(dataUrl.indexOf(",") + 1)), (c) =>
  c.charCodeAt(0),
);
