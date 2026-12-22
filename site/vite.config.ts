import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// connect-src 'none' makes the "zero network egress" badge a browser-enforced fact.
const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "font-src 'self'",
  "img-src 'self'",
  "connect-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export default defineConfig({
  base: "/mcp-guard/",
  assetsInclude: ["**/*.wasm"],
  build: { assetsInlineLimit: 0, modulePreload: { polyfill: false } },
  plugins: [
    react(),
    {
      name: "csp",
      apply: "build",
      transformIndexHtml: () => [
        {
          tag: "meta",
          attrs: { "http-equiv": "Content-Security-Policy", content: CSP },
          injectTo: "head-prepend",
        },
      ],
    },
  ],
});
