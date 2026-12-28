export type Kind = "json" | "python" | "typescript";

export type Finding = {
  rule: string;
  category: string;
  severity: "high" | "medium" | "low";
  ref: string;
  where: string;
  message: string;
  evidence: string;
};

/** The parts of `mcpscan scan --json` that the page shows. */
export type Report = {
  items: number;
  configured_servers: number;
  findings: Finding[];
  skipped: { reason: string }[];
  unread: { what: string }[];
  errors: { error: string }[];
  verdict: string;
};

type Message =
  | { type: "ready" }
  | { type: "failed"; message: string }
  | { type: "report"; id: number; report: Report }
  | { type: "error"; id: number; message: string };

export type WorkerLike = Pick<Worker, "postMessage" | "terminate" | "onmessage" | "onerror">;

export const SCAN_SECONDS = 20;
// Long enough for 6 MB on a slow phone connection. A download that stalls never fails by itself.
export const LOAD_SECONDS = 120;

/**
 * One worker, started on the first scan and kept for the next ones. A scan that runs past the
 * limit kills it, because busy Python can't be interrupted, and the next scan starts a new one.
 */
export function createClient(
  start: () => WorkerLike,
  seconds = SCAN_SECONDS,
  loadSeconds = LOAD_SECONDS,
) {
  let worker: WorkerLike | null = null;
  let ready: Promise<void> | null = null;
  let loading: ReturnType<typeof setTimeout> | undefined;
  let nextId = 0;
  let onReply: ((message: Message) => void) | null = null;

  function stop() {
    clearTimeout(loading);
    worker?.terminate();
    worker = null;
    ready = null;
    onReply = null;
  }

  function load(): Promise<void> {
    if (ready) return ready;
    ready = new Promise((resolve, reject) => {
      const fail = (message: string) => {
        const waiting = onReply;
        stop();
        reject(new Error(`The scanner didn't load: ${message}`));
        waiting?.({ type: "failed", message });
      };
      loading = setTimeout(
        () => fail(`nothing after ${loadSeconds} seconds. Check the connection and scan again.`),
        loadSeconds * 1000,
      );
      const started = start();
      worker = started;
      started.onmessage = ({ data }: MessageEvent<Message>) => {
        if (data.type === "ready") {
          clearTimeout(loading);
          resolve();
        } else if (data.type === "failed") fail(data.message);
        else onReply?.(data);
      };
      started.onerror = (event) => fail(event.message || "the worker crashed");
    });
    return ready;
  }

  async function scan(kind: Kind, text: string): Promise<Report> {
    await load();
    return new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        stop();
        reject(new Error(`Stopped: the scan took longer than ${seconds} seconds.`));
      }, seconds * 1000);
      onReply = (message) => {
        if ("id" in message && message.id !== id) return;
        clearTimeout(timer);
        if (message.type === "report") resolve(message.report);
        else if (message.type !== "ready") {
          stop(); // Python may be left half-way through something, so the next scan starts clean
          reject(new Error(message.message));
        }
      };
      worker?.postMessage({ id, kind, text });
    });
  }

  return { load, scan, stop };
}

/** How the verdict line is coloured. Only a scan with nothing to say gets the calm one. */
export function tone(verdict: string): "high" | "medium" | "low" {
  if (/^(DO NOT CONNECT|FIX FIRST)/.test(verdict)) return "high";
  return /^NOTHING/.test(verdict) ? "low" : "medium";
}

/**
 * A worker started from a file has its own content policy. One started from a blob inherits the
 * page's, so the rule that blocks other origins also covers the Python code.
 */
export function startWorker(): Worker {
  const entry = new URL("demo/worker.mjs", document.baseURI).href;
  const blob = new Blob([`import ${JSON.stringify(entry)};`], { type: "text/javascript" });
  return new Worker(URL.createObjectURL(blob), { type: "module" });
}
