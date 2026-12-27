import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

const REACT_CHUNK_RE =
  /\/node_modules\/(react|react-dom|scheduler|react-router|react-router-dom)\//;
const MARKDOWN_CHUNK_RE =
  /\/node_modules\/(react-markdown|remark-|rehype-|unified|mdast-|micromark|unist-|hast-|vfile|property-information|comma-separated-tokens|space-separated-tokens|decode-named-character-reference|character-entities|bail|trough|is-plain-obj|devlop|ccount|escape-string-regexp|markdown-table|longest-streak|trim-lines|zwitch|html-url-attributes|estree-util-is-identifier-name|style-to-js|inline-style-parser)\//;

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(import.meta.dirname, "src"),
    },
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/v1": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/logos": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/healthz": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/readyz": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/metrics": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
      "/mcp": {
        target: "http://127.0.0.1:8787",
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          const norm = id.replace(/\\/g, "/");
          if (REACT_CHUNK_RE.test(norm)) return "react";
          if (MARKDOWN_CHUNK_RE.test(norm)) return "markdown";
          return undefined;
        },
      },
    },
  },
});
