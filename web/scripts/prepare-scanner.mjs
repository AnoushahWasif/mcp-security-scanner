// Copies what the "Try it" box runs into public/scanner: the scanner's own Python source and
// the Pyodide runtime. Both are served from this site, so the page never loads code from a CDN.
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const source = join(web, "..", "src", "mcpscan");
const out = join(web, "public", "scanner");
const pyodide = dirname(createRequire(import.meta.url).resolve("pyodide/package.json"));

const RUNTIME = [
  "pyodide.mjs",
  "pyodide.asm.mjs",
  "pyodide.asm.wasm",
  "pyodide-lock.json",
  "python_stdlib.zip",
];

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "pyodide"), { recursive: true });
for (const name of RUNTIME) copyFileSync(join(pyodide, name), join(out, "pyodide", name));

const files = Object.fromEntries(
  readdirSync(source)
    .filter((name) => name.endsWith(".py"))
    .sort()
    .map((name) => [name, readFileSync(join(source, name), "utf8")]),
);
writeFileSync(join(out, "mcpscan.json"), JSON.stringify(files));
console.log(`scanner: ${Object.keys(files).length} Python files and Pyodide copied to public/scanner`);
