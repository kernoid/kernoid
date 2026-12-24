// SPDX-License-Identifier: MIT
// Checks the package as npm would get it: exactly the files meant, nothing they name missing, no dependencies, and
// usable – its types checked in full from a program with each of TypeScript's module resolutions, its code loaded by
// Node, and the to-do app checked and tested outside of the repository. Run `pnpm run build` first.

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const work = mkdtempSync(join(tmpdir(), "kernoid-sdk-"));
const problems = [];

/** The files below a directory, as paths from it. */
function files(directory, from = directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? files(path, from) : [relative(from, path)];
  });
}

try {
  execFileSync("npm", ["pack", "--ignore-scripts", "--pack-destination", work], { cwd: root, stdio: "pipe" });
  const archive = readdirSync(work).find((name) => name.endsWith(".tgz"));
  const installed = join(work, "node_modules", "@kernoid", "sdk");
  mkdirSync(installed, { recursive: true });
  execFileSync("tar", ["-xzf", join(work, archive), "-C", installed, "--strip-components", "1"]);

  const sources = files(join(root, "src")).map((path) => path.replace(/\.ts$/, ""));
  const wanted = new Set(["package.json", "README.md", "LICENSE"]);
  for (const path of sources) for (const end of [".js", ".js.map", ".d.ts"]) wanted.add(join("dist", path + end));
  const packed = files(installed);
  for (const path of packed) if (!wanted.has(path)) problems.push(`not meant to be in the package: ${path}`);
  for (const path of wanted) if (!packed.includes(path)) problems.push(`missing in the package: ${path}`);

  const manifest = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
  for (const kind of ["dependencies", "peerDependencies", "optionalDependencies", "bundleDependencies"]) {
    if (Object.keys(manifest[kind] ?? {}).length > 0) problems.push(`the package has ${kind}`);
  }
  for (const script of ["preinstall", "install", "postinstall", "prepare"]) {
    if (manifest.scripts?.[script]) problems.push(`the package has a script ${script}`);
  }
  if (manifest.license !== "MIT" || !readFileSync(join(installed, "LICENSE"), "utf8").includes("falkOSS")) {
    problems.push("the licence is not MIT with its copyright line");
  }
  for (const [name, targets] of Object.entries(manifest.exports)) {
    if (Object.keys(targets)[0] !== "types") problems.push(`exports["${name}"]: "types" has to come first`);
    for (const target of Object.values(targets)) {
      if (!existsSync(join(installed, target))) problems.push(`exports["${name}"]: no ${target}`);
    }
  }
  // Node and browsers resolve only whole file names; and nothing from elsewhere, not even Node's own modules.
  for (const path of packed.filter((path) => /\.(js|d\.ts)$/.test(path))) {
    const text = readFileSync(join(installed, path), "utf8");
    for (const [, from] of text.matchAll(/^(?:import|export)\b(?:[^;"=]*?\bfrom)?\s*"([^"]+)";?$/gm)) {
      const target = join(installed, dirname(path), from);
      if (!from.startsWith("./") && !from.startsWith("../")) problems.push(`${path} imports ${from}`);
      else if (!existsSync(target)) problems.push(`${path} imports ${from}, which is not there`);
    }
  }

  writeFileSync(join(work, "package.json"), '{ "type": "module" }');
  writeFileSync(
    join(work, "program.ts"),
    `import { basic, BrowserLogin, JmapClient, LoginClient, type Task } from "@kernoid/sdk";
const client = new JmapClient({ server: "https://kernoid.example.org", auth: basic("ada@example.org", "secret") });
export async function titles(account: string): Promise<(string | undefined)[]> {
  const { list } = await client.call("Task/get", { accountId: account, properties: ["title"] });
  // @ts-expect-error – only what was asked for is there.
  list[0]?.due;
  return list.map((task) => task.title);
}
export const task: Partial<Task> = { title: "Milk", progress: "completed" };
export const logins = [BrowserLogin, LoginClient];
`,
  );
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  for (const [module, resolution] of [
    ["NodeNext", "NodeNext"],
    ["ESNext", "Bundler"],
  ]) {
    const options = { module, moduleResolution: resolution, target: "ES2022", lib: ["ES2022", "DOM", "DOM.Iterable"] };
    const compilerOptions = { ...options, types: [], strict: true, exactOptionalPropertyTypes: true, noEmit: true };
    writeFileSync(join(work, "tsconfig.json"), JSON.stringify({ compilerOptions, files: ["program.ts"] }));
    try {
      execFileSync(process.execPath, [tsc, "-p", work], { stdio: "pipe" });
    } catch (error) {
      problems.push(`with moduleResolution ${resolution}:\n${error.stdout}`);
    }
  }
  const load = `const sdk = await import("@kernoid/sdk"); const { FakeKernoid } = await import("@kernoid/sdk/testing");
if (!(new FakeKernoid().connect() instanceof sdk.JmapClient)) process.exit(1)`;
  try {
    execFileSync(process.execPath, ["--input-type=module", "-e", load], { cwd: work, stdio: "pipe" });
  } catch (error) {
    problems.push(`Node cannot load it:\n${error.stderr}`);
  }
  // The example as somebody copies it, with the package from npm.
  const app = join(work, "todo");
  const example = join(root, "examples", "todo");
  cpSync(example, app, { recursive: true, filter: (path) => !/[\\/](node_modules|dist)$/.test(path) });
  const tools = join(root, "node_modules");
  for (const name of ["vite", "vitest"]) symlinkSync(join(tools, name), join(work, "node_modules", name), "junction");
  for (const command of [[tsc, "-p", app], [join(tools, "vitest", "vitest.mjs"), "run", "--root", app]]) {
    try {
      execFileSync(process.execPath, command, { cwd: app, stdio: "pipe" });
    } catch (error) {
      problems.push(`examples/todo, copied elsewhere:\n${error.stdout}${error.stderr}`);
    }
  }
  console.log(`${manifest.name} ${manifest.version}: ${packed.length} files`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log("the package is complete and usable");
