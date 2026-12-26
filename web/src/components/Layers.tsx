import { fraction, interval, type LayerRow } from "@/lib/results";

const CATEGORIES = ["poisoned", "risky", "squatting"] as const;

export function Layers({ rows }: { rows: LayerRow[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Split</th>
            <th>Layers</th>
            <th>Items</th>
            {CATEGORIES.map((c) => (
              <th key={c}>{c}: caught (95%)</th>
            ))}
            {CATEGORIES.map((c) => (
              <th key={`fa-${c}`}>{c}: honest flagged</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.split}-${r.layer}`}>
              <td>{r.split}</td>
              <td>{r.layer}</td>
              <td>{r.items}</td>
              {CATEGORIES.map((c) => {
                const x = r.categories[c];
                return (
                  <td key={c}>
                    {x.positives ? fraction(x.caught, x.positives) : "none in split"}{" "}
                    <span className="muted">{interval(x.recall_95)}</span>
                  </td>
                );
              })}
              {CATEGORIES.map((c) => (
                <td key={`fa-${c}`}>
                  {r.benign ? fraction(r.categories[c].benign_flagged, r.benign) : "none in split"}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
