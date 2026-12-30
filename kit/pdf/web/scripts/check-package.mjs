// SPDX-License-Identifier: MIT
// Checks the package as npm would get it: exactly the files meant, no dependencies, nothing its code names missing, and its
// types usable from outside of the repository. Builds it first (build.sh).

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const work = mkdtempSync(join(tmpdir(), "kernoid-pdf-"));
const problems = [];

/** The files below a directory, as paths from it. */
function files(directory, from = directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const path = join(directory, entry.name);
    return entry.isDirectory() ? files(path, from) : [relative(from, path)];
  });
}

try {
  execFileSync("sh", [join(root, "scripts", "build.sh")], { cwd: root, stdio: "inherit" });
  execFileSync("npm", ["pack", "--ignore-scripts", "--pack-destination", work], { cwd: root, stdio: "pipe" });
  const archive = readdirSync(work).find((name) => name.endsWith(".tgz"));
  const installed = join(work, "node_modules", "@kernoid", "pdf");
  mkdirSync(installed, { recursive: true });
  execFileSync("tar", ["-xzf", join(work, archive), "-C", installed, "--strip-components", "1"]);

  const wanted = new Set(["package.json", "README.md", "LICENSE", "licenses.txt"]);
  for (const name of ["kernoid_pdf", "kernoid_pdf_simd"]) wanted.add(join("wasm", `${name}.wasm.gz`));
  for (const path of files(join(root, "src"))) {
    for (const end of [".js", ".js.map", ".d.ts"]) wanted.add(join("dist", path.replace(/\.ts$/, end)));
  }
  const packed = files(installed);
  for (const path of packed) if (!wanted.has(path)) problems.push(`not meant to be in the package: ${path}`);
  for (const path of wanted) if (!packed.includes(path)) problems.push(`missing in the package: ${path}`);

  const manifest = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
  for (const kind of ["dependencies", "peerDependencies", "optionalDependencies", "bundleDependencies"]) {
    if (Object.keys(manifest[kind] ?? {}).length > 0) problems.push(`the package has ${kind}`);
  }
  if (manifest.license !== "MIT" || !readFileSync(join(installed, "LICENSE"), "utf8").includes("falkOSS")) {
    problems.push("the licence is not MIT with its copyright line");
  }
  for (const [name, targets] of Object.entries(manifest.exports)) {
    for (const target of Object.values(targets)) {
      if (!existsSync(join(installed, target))) problems.push(`exports["${name}"]: no ${target}`);
    }
  }
  // Imports, and what is only named as an address: the worker and the WebAssembly.
  for (const path of packed.filter((path) => path.endsWith(".js"))) {
    const text = readFileSync(join(installed, path), "utf8");
    const named = [
      ...text.matchAll(/^(?:import|export)\b(?:[^;"=]*?\bfrom)?\s*"([^"]+)";?$/gm),
      ...text.matchAll(/new URL\("([^"]+)", import\.meta\.url\)/g),
    ];
    for (const [, target] of named) {
      if (!existsSync(join(installed, dirname(path), target))) problems.push(`${path} names ${target}, which is not there`);
    }
  }
  if (/^\s*(import|export)\b/m.test(readFileSync(join(installed, "dist", "worker.js"), "utf8"))) {
    problems.push("dist/worker.js imports or exports: it has to be a classic script");
  }
  if (/^\s*import\b/m.test(readFileSync(join(installed, "dist", "shell.js"), "utf8"))) {
    problems.push("dist/shell.js imports: a service worker built with it would be more than one file");
  }

  writeFileSync(join(work, "package.json"), '{ "type": "module" }');
  writeFileSync(
    join(work, "program.ts"),
    `import { Pdf, PdfError, type Picture } from "@kernoid/pdf";
import { needed } from "@kernoid/pdf/shell";
export async function first(file: ArrayBuffer): Promise<Picture | string> {
  try {
    const pdf = await Pdf.open(file);
    const [width, height] = pdf.sizes[0]!;
    return await pdf.draw({ page: 0, scale: 1, x: 0, y: 0, width: Math.round(width), height: Math.round(height) });
  } catch (error) {
    return error instanceof PdfError ? error.reason : "offline";
  }
}
export const kept: string[] = ["index.js"].filter((name) => needed(name));
`,
  );
  const tsc = join(root, "node_modules", "typescript", "bin", "tsc");
  for (const resolution of [["nodenext", "nodenext"], ["esnext", "bundler"]]) {
    const [module, moduleResolution] = resolution;
    try {
      execFileSync(
        process.execPath,
        [tsc, "--noEmit", "--strict", "--target", "es2024", "--lib", "es2024,dom", "--module", module, "--moduleResolution", moduleResolution, "program.ts"],
        { cwd: work, stdio: "pipe" },
      );
    } catch (error) {
      problems.push(`its types with ${moduleResolution}: ${error.stdout}`);
    }
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
for (const problem of problems) console.error(problem);
if (problems.length > 0) process.exit(1);
console.log("the package is as it is meant to be");
