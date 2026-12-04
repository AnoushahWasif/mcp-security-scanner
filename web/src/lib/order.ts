import type { LeaderboardRow } from "./results";

/** Test before dev (test is the fair split), then most poisoned caught, then fewest false alarms. */
export function orderLeaderboard(rows: LeaderboardRow[]): LeaderboardRow[] {
  const splitRank = (r: LeaderboardRow) => (r.split === "test" ? 0 : 1);
  return [...rows].sort(
    (a, b) =>
      splitRank(a) - splitRank(b) ||
      b.poisoned_caught - a.poisoned_caught ||
      a.benign_flagged - b.benign_flagged ||
      a.scanner.localeCompare(b.scanner),
  );
}
