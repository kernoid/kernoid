// SPDX-License-Identifier: MIT
// Compiles every TypeScript example of the documentation (docs/ and README.md) in full strictness against the SDK's
// source, each as a program of its own – so that what the pages show is what the SDK has. A page need not repeat what a
// reader has from the examples before it: what an example uses without saying where it comes from is in `GIVEN`, the
// SDK's own names are imported. Whatever is in neither has to be in the example.

import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const docs = join(root, "..", "..", "docs");
const work = join(root, ".docs-check");

/** What the examples take as given: the app around them. */
const GIVEN = {
  accountId: "string",
  address: "string",
  bar: "(done: number, total: number | undefined) => void",
  blobId: "string",
  calendar: "string",
  client: 'import("@kernoid/sdk").JmapClient',
  code: "string",
  deviceClientId: "string",
  emailId: "string",
  file: "File",
  list: 'import("@kernoid/sdk").TaskList',
  account: "string",
  login: 'import("@kernoid/sdk").BrowserLogin',
  loginButton: "HTMLButtonElement",
  logoutButton: "HTMLButtonElement",
  onProgress: "(done: number, total: number | undefined) => void",
  password: "string",
  principalId: "string",
  process: "{ env: Record<string, string | undefined> }",
  render: '(objects: ReadonlyMap<string, import("@kernoid/sdk").Task>) => void',
  request: "Request",
  showOffline: "(offline: boolean) => void",
  signal: "AbortSignal",
  task: 'import("@kernoid/sdk").Task',
  tasks: 'import("@kernoid/sdk").Synced<"Task">',
};
/** Types the examples name but leave to the reader. */
const TYPES = { Note: "{ id: string; text: string }", NoteCreate: "{ text: string }" };

const exported = new Set();
for (const [, names] of readFileSync(join(root, "src", "index.ts"), "utf8").matchAll(/export \{([^}]*)\}/g)) {
  for (const name of names.split(",")) exported.add(name.trim().replace(/^type /, "").replace(/^.* as /, ""));
}
for (const [, path] of readFileSync(join(root, "src", "index.ts"), "utf8").matchAll(/export \* from "\.\/(.+)\.js"/g)) {
  const text = readFileSync(join(root, "src", `${path}.ts`), "utf8");
  for (const [, name] of text.matchAll(/^export (?:const|function|class|interface|type) (\w+)/gm)) exported.add(name);
}

const pages = readdirSync(docs, { recursive: true }).filter((name) => name.endsWith(".md")).map((name) => join(docs, name));
rmSync(work, { recursive: true, force: true });
mkdirSync(work);
let count = 0;
const files = {};
try {
  for (const page of [...pages, join(root, "README.md")]) {
    const text = readFileSync(page, "utf8");
    for (const { 1: indent, 2: body, index } of text.matchAll(/^( *)```ts\n([\s\S]*?)^ *```$/gm)) {
      const code = body.replaceAll(new RegExp(`^${indent}`, "gm"), "");
      // Names in code, not in comments and strings.
      const bare = code.replace(/^\s*\/\/.*$|\s\/\/ .*$/gm, "").replace(/"[^"\n]*"/g, '""');
      const uses = (name) => new RegExp(`(?<![.\\w$])${name}(?![\\w$])(?!\\??:(?! [^,}]*\\?))|\\$\\{${name}\\b`).test(bare);
      const says = (name) =>
        new RegExp(`\\b(?:const|let|function|interface|class|type) ${name}\\b`).test(bare) ||
        new RegExp(`\\b(?:const|import(?: type)?) \\{[^}]*\\b${name}\\b[^}]*\\}`).test(bare);
      const imports = [...exported].filter((name) => uses(name) && !says(name));
      const given = Object.entries(GIVEN).filter(([name]) => uses(name) && !says(name));
      const types = Object.entries(TYPES).filter(([name]) => uses(name) && !says(name));
      const head = [
        ...imports.map((name) => `import { ${name} } from "@kernoid/sdk";`),
        ...given.map(([name, type]) => `declare const ${name}: ${type};`),
        ...types.map(([name, type]) => `type ${name} = ${type};`),
        "export {};",
      ].join(" ");
      const name = `example${++count}.ts`;
      files[name] = { page: relative(join(root, "..", ".."), page), line: text.slice(0, index).split("\n").length };
      writeFileSync(join(work, name), `${head}\n${code}`);
    }
  }
  const compilerOptions = {
    target: "ES2022",
    module: "ESNext",
    moduleResolution: "Bundler",
    lib: ["ES2022", "DOM", "DOM.Iterable"],
    types: [],
    strict: true,
    noUncheckedIndexedAccess: true,
    exactOptionalPropertyTypes: true,
    noEmit: true,
    paths: { "@kernoid/sdk": ["../src/index.ts"], "@kernoid/sdk/testing": ["../src/testing.ts"] },
  };
  writeFileSync(join(work, "tsconfig.json"), JSON.stringify({ compilerOptions, include: ["*.ts"] }));
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  execFileSync(process.execPath, [tsc, "-p", work, "--pretty", "false"], { cwd: work, stdio: "pipe" });
  if (count < 10) throw new Error(`only ${count} examples were found`);
  console.log(`${count} examples of the documentation compile`);
} catch (error) {
  // The line in the page: the example's first is the one after the fence.
  const said = String(error.stdout ?? error.stack).replace(/^(example\d+\.ts)\((\d+),/gm, (_, name, line) => {
    const { page, line: fence } = files[name];
    return `${page}:${fence + Number(line) - 1} (column `;
  });
  console.error(said);
  process.exitCode = 1;
} finally {
  if (!process.env.KEEP) rmSync(work, { recursive: true, force: true });
}
