// Loads Python once, then scans whatever the page sends. The page kills this worker if a scan
// takes too long, which is the only way to stop Python that is busy.
import { createScanner } from "./engine.mjs";

const base = new URL("../scanner/", import.meta.url);

async function load() {
  const { loadPyodide } = await import(new URL("pyodide/pyodide.mjs", base).href);
  const [pyodide, source] = await Promise.all([
    loadPyodide({ indexURL: new URL("pyodide/", base).href }),
    fetch(new URL("mcpscan.json", base)),
  ]);
  if (!source.ok) throw new Error(`scanner source: HTTP ${source.status}`);
  return createScanner(pyodide, await source.json());
}

const ready = load();
ready.then(
  () => self.postMessage({ type: "ready" }),
  (error) => self.postMessage({ type: "failed", message: String(error?.message ?? error) }),
);

self.onmessage = async ({ data }) => {
  try {
    const scan = await ready;
    self.postMessage({ type: "report", id: data.id, report: scan(data.kind, data.text) });
  } catch (error) {
    self.postMessage({ type: "error", id: data.id, message: String(error?.message ?? error) });
  }
};
