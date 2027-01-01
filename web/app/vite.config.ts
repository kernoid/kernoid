// SPDX-License-Identifier: AGPL-3.0-or-later
// The build goes to dist/, which the kernoid binary embeds and serves at /app: the app (index.html), what a link
// opens (link.html) and where one leads (leave.html). In development, http.web_app may name dist/ instead.
/// <reference types="vitest/config" />
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

export default defineConfig({
  base: "/app/",
  plugins: [svelte()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: true,
    assetsInlineLimit: 0,
    rollupOptions: { input: { app: "index.html", link: "link.html", leave: "leave.html" } },
  },
  // The longer name first: an alias also stands for what is below its name.
  resolve: {
    alias: {
      "@kernoid/pdf": new URL("../../kit/pdf/web/src/index.ts", import.meta.url).pathname,
      "@kernoid/sdk/openapi": new URL("../../kit/ts/src/openapi.ts", import.meta.url).pathname,
      "@kernoid/sdk": new URL("../../kit/ts/src/index.ts", import.meta.url).pathname,
    },
  },
  // The SDK and what draws PDFs are in the kit: the development server may read them there.
  server: { fs: { allow: ["..", "../../kit/ts/src", "../../kit/pdf/web"] } },
  // The tests are of plain functions: no browser needed. One reads the style sheet, which would be empty otherwise.
  test: { environment: "node", css: { include: [/style\.css/] } },
});
