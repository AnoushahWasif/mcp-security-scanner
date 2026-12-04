import { fraction, results } from "@/lib/results";

export default function Home() {
  const test = results.leaderboard.filter((r) => r.split === "test");
  return (
    <>
      <h1>mcp-security-scanner</h1>
      <p>
        Results on the held-out test split:{" "}
        {test
          .map((r) => `${r.scanner} caught ${fraction(r.poisoned_caught, r.poisoned_total)}`)
          .join(", ")}
        .
      </p>
    </>
  );
}
