"use client";

import { useEffect, useRef, useState } from "react";
import { SAMPLES } from "@/lib/samples";
import { createClient, startWorker, tone, type Kind, type Report } from "@/lib/scanner";

type State =
  | { step: "idle" }
  | { step: "busy" }
  | { step: "done"; report: Report }
  | { step: "failed"; message: string };

const KINDS: { value: Kind; label: string }[] = [
  { value: "json", label: "Client config or tool list (JSON)" },
  { value: "python", label: "Python server source" },
  { value: "typescript", label: "TypeScript or JavaScript server source" },
];

export function ScanBox() {
  const [kind, setKind] = useState<Kind>(SAMPLES[0].kind);
  const [text, setText] = useState(SAMPLES[0].text);
  const [state, setState] = useState<State>({ step: "idle" });
  const client = useRef<ReturnType<typeof createClient> | null>(null);

  useEffect(() => () => client.current?.stop(), []);

  function scanner() {
    client.current ??= createClient(startWorker);
    return client.current;
  }

  // Python takes seconds to start, so it starts when someone first uses the box. If that fails,
  // Scan tries again and shows the error.
  function warmUp() {
    scanner().load().catch(() => {});
  }

  // An old report next to new text would read as the new text's result.
  function change(nextKind: Kind, nextText: string) {
    setKind(nextKind);
    setText(nextText);
    setState({ step: "idle" });
  }

  async function scan() {
    setState({ step: "busy" });
    try {
      setState({ step: "done", report: await scanner().scan(kind, text) });
    } catch (error) {
      setState({ step: "failed", message: error instanceof Error ? error.message : String(error) });
    }
  }

  const busy = state.step === "busy";
  return (
    <div className="scan" onFocus={warmUp}>
      <div className="row">
        <span>Examples:</span>
        {SAMPLES.map((s) => (
          <button key={s.label} type="button" disabled={busy} onClick={() => change(s.kind, s.text)}>
            {s.label}
          </button>
        ))}
      </div>
      <label htmlFor="scan-kind">What you&apos;re pasting</label>
      <select
        id="scan-kind"
        value={kind}
        disabled={busy}
        onChange={(e) => change(e.target.value as Kind, text)}
      >
        {KINDS.map((k) => (
          <option key={k.value} value={k.value}>
            {k.label}
          </option>
        ))}
      </select>
      <label htmlFor="scan-text">Text to scan</label>
      <textarea
        id="scan-text"
        rows={14}
        spellCheck={false}
        autoComplete="off"
        value={text}
        readOnly={busy}
        onChange={(e) => change(kind, e.target.value)}
      />
      <button type="button" className="primary" disabled={busy || !text.trim()} onClick={scan}>
        {busy ? "Scanning…" : "Scan"}
      </button>
      <div role="status">
        {busy && <p className="muted">Starting Python for the first scan can take 10 to 20 seconds.</p>}
        {state.step === "failed" && <p className="bad">{state.message}</p>}
        {state.step === "done" && <Result report={state.report} />}
      </div>
    </div>
  );
}

function Result({ report }: { report: Report }) {
  return (
    <>
      <p className={`verdict ${tone(report.verdict)}`}>{report.verdict}</p>
      <ul className="findings">
        {report.findings.map((f, i) => (
          <li key={i}>
            <strong className={f.severity}>{f.severity.toUpperCase()}</strong> {f.message}
            <div className="muted">
              {f.rule} in <code>{f.ref}</code>, {f.where}
            </div>
            {f.evidence && <code className="evidence">{f.evidence}</code>}
          </li>
        ))}
        {report.errors.map((e, i) => (
          <li key={`error-${i}`}>
            <strong className="high">ERROR</strong> {e.error}
          </li>
        ))}
        {report.skipped.map((s, i) => (
          <li key={`skipped-${i}`}>Not scanned: {s.reason}</li>
        ))}
        {report.unread.map((u, i) => (
          <li key={`unread-${i}`}>Couldn&apos;t read {u.what}</li>
        ))}
      </ul>
      <p className="muted">
        Read {report.items} definitions and {report.configured_servers} configured servers.
      </p>
    </>
  );
}
