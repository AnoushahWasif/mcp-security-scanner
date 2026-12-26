// Shape of public/results.json, written by `python -m mcpscan.site`. The site only displays it.
import data from "../../public/results.json";

export type Interval = [number, number] | null;

/** heldout-sealed is the half of the held-out split that rules v5 never saw. */
export type Split = "dev" | "test" | "heldout" | "heldout-sealed";

export type LeaderboardRow = {
  scanner: string;
  split: Split;
  tuned_on_this_split: boolean;
  poisoned_caught: number;
  poisoned_total: number;
  recall: number | null;
  recall_95: Interval;
  benign_flagged: number;
  benign_total: number;
  false_alarms_per_100: number | null;
  false_alarms_per_100_95: Interval;
  source: string;
};

export type CategoryResult = {
  positives: number;
  caught: number;
  recall: number | null;
  recall_95: Interval;
  benign_flagged: number;
  false_alarms_per_100: number | null;
  false_alarms_per_100_95: Interval;
};

export type LayerRow = {
  split: Split;
  layer: string;
  items: number;
  benign: number;
  categories: Record<"poisoned" | "risky" | "squatting", CategoryResult>;
  poisoned_recall_by_type: Record<string, string>;
  source: string;
};

export type Source = {
  name: string;
  split: Split;
  items: number;
  labels: Record<string, number>;
};

export type Results = {
  leaderboard: LeaderboardRow[];
  layers: LayerRow[];
  sources: Source[];
};

// JSON imports type arrays as number[] and strings as string; the Python side guarantees the
// narrower shape, and test_site.py checks the file is a fresh build.
export const results = data as unknown as Results;

/** "4 / 4" */
export function fraction(caught: number, total: number): string {
  return `${caught} / ${total}`;
}

/** 0.51 -> "51%"; null -> "–" */
export function percent(value: number | null): string {
  return value === null ? "–" : `${Math.round(value * 100)}%`;
}

/** [0.51, 1] -> "51–100%" */
export function interval(range: Interval): string {
  if (!range) return "";
  return `${Math.round(range[0] * 100)}–${Math.round(range[1] * 100)}%`;
}

/** Already per 100: [0.1, 1.8] -> "0.1–1.8" */
export function rateInterval(range: Interval): string {
  return range ? `${range[0]}–${range[1]}` : "";
}
