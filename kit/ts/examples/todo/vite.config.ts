// SPDX-License-Identifier: MIT
/// <reference types="vitest/config" />
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// In kernoid's repository, the SDK's source beside this example; copied out of it, the package from npm.
const source = fileURLToPath(new URL("../../src/index.ts", import.meta.url));

export default defineConfig({
  resolve: { alias: existsSync(source) ? { "@kernoid/sdk": source } : {} },
  server: { port: 5173, strictPort: true, fs: { allow: ["../.."] } },
  test: { environment: "node" },
});
