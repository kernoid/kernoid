// SPDX-License-Identifier: MIT
/// <reference types="vitest/config" />
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// In kernoid's repository, the SDK's source beside this example; copied out of it, the package from npm.
const source = (file: string) => fileURLToPath(new URL(`../../src/${file}.ts`, import.meta.url));
const alias = { "@kernoid/sdk/testing": source("testing"), "@kernoid/sdk": source("index") };

export default defineConfig({
  resolve: { alias: existsSync(source("index")) ? alias : {} },
  server: { port: 5173, strictPort: true, fs: { allow: ["../.."] } },
  test: { environment: "node" },
});
