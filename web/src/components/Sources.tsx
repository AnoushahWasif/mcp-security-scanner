import type { Source } from "@/lib/results";

const LABELS = ["poisoned", "risky", "squatting", "benign"];

export function Sources({ sources }: { sources: Source[] }) {
  const ordered = [...sources].sort(
    (a, b) => a.split.localeCompare(b.split) || b.items - a.items,
  );
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Split</th>
            <th>Items</th>
            {LABELS.map((l) => (
              <th key={l}>{l}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {ordered.map((s) => (
            <tr key={s.name}>
              <td>{s.name}</td>
              <td>{s.split}</td>
              <td>{s.items}</td>
              {LABELS.map((l) => (
                <td key={l}>{s.labels[l] ?? 0}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
