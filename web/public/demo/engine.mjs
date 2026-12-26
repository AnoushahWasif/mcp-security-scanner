// Runs the scanner's own Python code. Plain JavaScript with no imports, so the browser worker
// and the tests load the same file.

/** File names the scanner sees. The suffix is how it picks a reader. */
export const FILE_NAMES = { json: "pasted.json", python: "server.py", typescript: "server.ts" };

const SCAN = `
import json
from pathlib import Path
from mcpscan import cli

def scan_pasted(name, text):
    path = Path("/work/pasted") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace", newline="")
    try:
        return json.dumps(cli.scan([path]))
    finally:
        path.unlink()

scan_pasted
`;

/**
 * @param {any} pyodide a loaded Pyodide
 * @param {Record<string, string>} files scanner source by file name
 * @returns {(kind: keyof typeof FILE_NAMES, text: string) => any} scan function
 */
export function createScanner(pyodide, files) {
  pyodide.FS.mkdirTree("/app/mcpscan");
  for (const [name, text] of Object.entries(files)) {
    pyodide.FS.writeFile(`/app/mcpscan/${name}`, text);
  }
  pyodide.runPython("import sys; sys.path.insert(0, '/app')");
  const scan = pyodide.runPython(SCAN);
  return (kind, text) => {
    if (!Object.hasOwn(FILE_NAMES, kind)) throw new Error(`unknown kind: ${kind}`);
    try {
      return JSON.parse(scan(FILE_NAMES[kind], text));
    } catch (error) {
      // The browser gives Python a smaller stack than a terminal does.
      if (error instanceof RangeError) throw new Error("The text is nested too deeply to scan.");
      // A Python error carries the whole traceback; its last line is the part that says why.
      const why = String(error?.message ?? error).trim().split("\n").at(-1);
      throw new Error(`The scanner failed on this text: ${why}`);
    }
  };
}
