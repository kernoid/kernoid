// SPDX-License-Identifier: AGPL-3.0-or-later
// kernoid serves the build at /login (http.login_ui).
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [svelte()],
  base: "/login/",
  build: { outDir: "dist", emptyOutDir: true, sourcemap: true },
  resolve: { alias: { "@kernoid/sdk": new URL("../../kit/ts/src/index.ts", import.meta.url).pathname } },
  // The SDK is in the kit: the development server may read it there.
  server: { fs: { allow: ["..", "../../kit/ts/src"] } },
});
