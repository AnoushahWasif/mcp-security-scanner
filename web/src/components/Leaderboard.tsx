import { fraction, interval, rateInterval, type LeaderboardRow } from "@/lib/results";
import { orderLeaderboard } from "@/lib/order";

const REPO = "https://github.com/AnoushahWasif/mcp-security-scanner/blob/main/";

export function Leaderboard({ rows }: { rows: LeaderboardRow[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Split</th>
            <th>Scanner</th>
            <th>Poisoned caught</th>
            <th>95% range</th>
            <th>Honest items flagged</th>
            <th>Per 100 (95% range)</th>
          </tr>
        </thead>
        <tbody>
          {orderLeaderboard(rows).map((r) => (
            <tr key={`${r.split}-${r.scanner}`}>
              <td>{r.split}</td>
              <td>
                {r.scanner}
                {r.tuned_on_this_split && <span className="tuned"> tuned on this split</span>}
              </td>
              <td>{fraction(r.poisoned_caught, r.poisoned_total)}</td>
              <td>{interval(r.recall_95)}</td>
              <td>{r.benign_total ? fraction(r.benign_flagged, r.benign_total) : "none in split"}</td>
              <td>
                {r.false_alarms_per_100 !== null &&
                  `${r.false_alarms_per_100} (${rateInterval(r.false_alarms_per_100_95)})`}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted">
        Sources:{" "}
        {[...new Set(rows.map((r) => r.source))].map((s, i) => (
          <span key={s}>
            {i > 0 && ", "}
            <a href={REPO + s}>{s}</a>
          </span>
        ))}
      </p>
    </div>
  );
}
