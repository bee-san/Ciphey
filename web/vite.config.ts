import { resolve } from "node:path";
import { defineConfig } from "vite";
import { shell } from "./scripts/shell.ts";
import { tronThemes } from "./scripts/tron.ts";

// The site lives at https://bee-san.github.io/Ciphey/. BASE_PATH overrides it, e.g. "/" to
// serve dist/ at the root of another host.
const base = process.env.BASE_PATH ?? "/Ciphey/";

export default defineConfig({
  base,
  plugins: [
    shell({
      versionsFile: resolve(import.meta.dirname, "src/wasm/versions.json"),
      fonts: ["src/styles/default/fonts", "src/styles/tron-ui/fonts", "src/styles/evangelion/fonts", "src/styles/miku/fonts", "src/styles/barbie/fonts", "src/styles/lumon/fonts"].map((dir) => resolve(import.meta.dirname, dir)),
      commit: process.env.GITHUB_SHA,
    }),
  ],
  css: { postcss: { plugins: [tronThemes()] } },
  build: {
    target: "es2022",
    // Three tools, each a page with its own worker and WebAssembly module, loaded only there,
    // the chat and the trial page where an AI drives the first of them, and the privacy policy
    rollupOptions: {
      input: {
        decode: resolve(import.meta.dirname, "index.html"),
        identify: resolve(import.meta.dirname, "identify/index.html"),
        language: resolve(import.meta.dirname, "language/index.html"),
        chat: resolve(import.meta.dirname, "chat/index.html"),
        ai: resolve(import.meta.dirname, "ai/index.html"),
        privacy: resolve(import.meta.dirname, "privacy.html"),
      },
    },
    // No data: URLs (the CSP has no data: source); every asset is a file
    assetsInlineLimit: 0,
    reportCompressedSize: false,
  },
  worker: { format: "es" },
  server: { fs: { allow: [".."] } },
});
