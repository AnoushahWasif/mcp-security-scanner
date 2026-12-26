import type { LeaderboardRow } from "./results";

/** Sealed half, held-out, test, dev (from fairest to tuned), then most poisoned caught, then fewest false alarms. */
export function orderLeaderboard(rows: LeaderboardRow[]): LeaderboardRow[] {
  const splitRank = (r: LeaderboardRow) => ["heldout-sealed", "heldout", "test", "dev"].indexOf(r.split);
  return [...rows].sort(
    (a, b) =>
      splitRank(a) - splitRank(b) ||
      b.poisoned_caught - a.poisoned_caught ||
      a.benign_flagged - b.benign_flagged ||
      a.scanner.localeCompare(b.scanner),
  );
}
