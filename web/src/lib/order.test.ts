import { describe, expect, it } from "vitest";
import { orderLeaderboard } from "./order";
import type { LeaderboardRow } from "./results";

function row(scanner: string, split: LeaderboardRow["split"], caught: number, flagged: number): LeaderboardRow {
  return {
    scanner,
    split,
    tuned_on_this_split: false,
    poisoned_caught: caught,
    poisoned_total: 4,
    recall: null,
    recall_95: null,
    benign_flagged: flagged,
    benign_total: 100,
    false_alarms_per_100: null,
    false_alarms_per_100_95: null,
    source: "reports/x.json",
  };
}

describe("orderLeaderboard", () => {
  it("puts heldout, test, dev in that order, then most caught, then fewest false alarms", () => {
    const ordered = orderLeaderboard([
      row("a", "dev", 4, 0),
      row("b", "test", 1, 8),
      row("c", "test", 4, 1),
      row("d", "test", 4, 0),
      row("e", "heldout", 1, 0),
    ]);
    expect(ordered.map((r) => r.scanner)).toEqual(["e", "d", "c", "b", "a"]);
  });

  it("doesn't change the input", () => {
    const rows = [row("a", "dev", 1, 0), row("b", "test", 1, 0)];
    orderLeaderboard(rows);
    expect(rows.map((r) => r.scanner)).toEqual(["a", "b"]);
  });
});
