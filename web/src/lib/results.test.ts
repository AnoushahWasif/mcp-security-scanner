import { describe, expect, it } from "vitest";
import { fraction, interval, percent, rateInterval, results } from "./results";

describe("formatting", () => {
  it("formats fractions, percents and intervals", () => {
    expect(fraction(4, 4)).toBe("4 / 4");
    expect(percent(0.513)).toBe("51%");
    expect(percent(null)).toBe("–");
    expect(interval([0.51, 1])).toBe("51–100%");
    expect(interval(null)).toBe("");
    expect(rateInterval([0.1, 1.8])).toBe("0.1–1.8");
  });
});

describe("results.json", () => {
  it("has both scanners on every split", () => {
    const keys = results.leaderboard.map((r) => `${r.split}:${r.scanner}`).sort();
    expect(keys).toHaveLength(8);
    expect(new Set(results.leaderboard.map((r) => r.split))).toEqual(new Set(["dev", "test", "heldout", "heldout-sealed"]));
  });

  it("marks only a scanner tuned on dev as tuned", () => {
    for (const row of results.leaderboard) {
      if (row.tuned_on_this_split) expect(row.split).toBe("dev");
    }
  });

  it("cites a report for every block", () => {
    for (const row of [...results.leaderboard, ...results.layers]) {
      expect(row.source).toMatch(/^reports\/[\w.+-]+\.json$/);
    }
  });
});
