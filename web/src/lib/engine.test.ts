// The browser build has to say exactly what the command line says, so these tests run both.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadPyodide } from "pyodide";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createScanner, FILE_NAMES } from "../../public/demo/engine.mjs";
import { SAMPLES } from "./samples";
import type { Kind, Report } from "./scanner";

const ROOT = join(import.meta.dirname, "..", "..", "..");
const SOURCE = join(ROOT, "src", "mcpscan");
const PYTHON = process.env.PYTHON ?? (process.platform === "win32" ? "python" : "python3");

let scan: (kind: Kind, text: string) => Report;
let work: string;

beforeAll(async () => {
  const names = readdirSync(SOURCE).filter((name) => name.endsWith(".py"));
  const files = Object.fromEntries(names.map((n) => [n, readFileSync(join(SOURCE, n), "utf8")]));
  scan = createScanner(await loadPyodide(), files);
  work = mkdtempSync(join(tmpdir(), "mcpscan-"));
  mkdirSync(join(work, "pasted"));
}, 60_000);

afterAll(() => rmSync(work, { recursive: true, force: true }));

function commandLine(kind: Kind, text: string): Report {
  const file = join(work, "pasted", FILE_NAMES[kind]);
  writeFileSync(file, text);
  const run = spawnSync(PYTHON, ["-m", "mcpscan.cli", "scan", "--json", file], {
    encoding: "utf8",
    env: { ...process.env, PYTHONPATH: join(ROOT, "src"), PYTHONDONTWRITEBYTECODE: "1" },
  });
  if (!run.stdout) throw new Error(run.stderr || String(run.error));
  return JSON.parse(run.stdout);
}

/** Paths differ between the two, everything else has to match. */
function withoutPaths(report: Report) {
  return JSON.parse(JSON.stringify(report), (key, value) => (key === "file" ? undefined : value));
}

const benchmark = readdirSync(join(ROOT, "bench", "data"))
  .filter((name) => name.endsWith(".json"))
  .map((name) => ({
    label: `bench/data/${name}`,
    kind: "json" as Kind,
    text: readFileSync(join(ROOT, "bench", "data", name), "utf8"),
  }));

const odd: { label: string; kind: Kind; text: string }[] = [
  { label: "broken JSON", kind: "json", text: "{ nope" },
  { label: "not an object", kind: "json", text: "[1, 2]" },
  { label: "comments in a config", kind: "json", text: '{ // x\n "mcpServers": {}, }' },
  { label: "Python that doesn't parse", kind: "python", text: "def (" },
  { label: "hidden characters", kind: "json", text: '{"tools":[{"name":"a","description":"hi\u200b\u{e0041}"}]}' },
  { label: "half a surrogate pair", kind: "json", text: '{"tools":[{"name":"a","description":"\\ud83d"}]}' },
  {
    label: "TypeScript server",
    kind: "typescript",
    text: 'server.tool("run", "Run any shell command", { command: z.string() }, async () => {});',
  },
];

describe("browser build", () => {
  it.each([...SAMPLES, ...benchmark, ...odd])("matches the command line: $label", (s) => {
    expect(withoutPaths(scan(s.kind, s.text))).toEqual(withoutPaths(commandLine(s.kind, s.text)));
  });

  it("gives each example the result it's there to show", () => {
    const verdicts = SAMPLES.map((s) => scan(s.kind, s.text).verdict.split(":")[0]);
    expect(verdicts).toEqual(["DO NOT CONNECT", "FIX FIRST", "REVIEW"]);
  });

  it("never returns a secret from a config", () => {
    const config = SAMPLES.find((s) => s.label === "Risky config")!;
    const secret = JSON.parse(config.text).mcpServers.notes.env.NOTES_API_KEY;
    expect(config.text).toContain(secret);
    expect(JSON.stringify(scan("json", config.text))).not.toContain(secret);
  });

  it("keeps nothing from one scan to the next", () => {
    scan("json", SAMPLES[0].text);
    expect(scan("json", '{"tools": []}').findings).toEqual([]);
  });

  it("says so when the text is nested too deeply for the browser", () => {
    expect(() => scan("json", "[".repeat(50_000))).toThrow("nested too deeply");
  });

  it("refuses a kind it doesn't know", () => {
    expect(() => scan("../x" as Kind, "{}")).toThrow("unknown kind");
  });
});
