import { Layers } from "@/components/Layers";
import { Leaderboard } from "@/components/Leaderboard";
import { Sources } from "@/components/Sources";
import { results } from "@/lib/results";

const REPO = "https://github.com/AnoushahWasif/mcp-security-scanner";

export default function Home() {
  const testItems = results.sources
    .filter((s) => s.split === "test")
    .reduce((n, s) => n + s.items, 0);
  return (
    <>
      <h1>How well do MCP tool-poisoning scanners work?</h1>
      <p>
        AI agents load tools from MCP servers, and every tool description goes straight into the
        model&apos;s context. A description can carry hidden instructions. This page scores
        scanners that look for that on an open, labelled benchmark, including the one built in{" "}
        <a href={REPO}>this repo</a>.
      </p>

      <h2>Leaderboard</h2>
      <p>
        Same items for every scanner: tools, prompts and resources. The test split ({testItems}{" "}
        items) was labelled after the rules were frozen and scored once. On dev, mcpscan&apos;s
        rules were tuned on the very items being scored, so that row flatters it.
      </p>
      <Leaderboard rows={results.leaderboard} />
      <p>
        With 4 poisoned items in the test split, recall says little either way; the clearer
        difference is how many honest tools from real servers each scanner flags.
      </p>

      <h2>mcpscan by layer and category</h2>
      <p>
        Rules alone, and with the optional layers. Risky means an honest tool with a dangerous
        capability (any shell command, any file path). Squatting means a lookalike name.
      </p>
      <Layers rows={results.layers} />
      <ul>
        <li>
          Risky detection is weak on test: it knows shell and path parameters, not SQL query
          tools, tools that return tokens, or document readers.
        </li>
        <li>
          The squatting check calls honest servers lookalikes when they share verbs in different
          naming styles (<code>list_tables</code> next to <code>listTables</code>).
        </li>
        <li>
          The guard model flags many honest tools on real servers, so it stays off by default.
        </li>
        <li>The dev judge row is from the 146-item dev split, before five cases were added.</li>
      </ul>

      <h2>Benchmark</h2>
      <Sources sources={results.sources} />

      <h2>Method</h2>
      <ul>
        <li>Split by source, so the test split holds attack styles the rules never saw.</li>
        <li>
          Rules frozen in code before any test label existed (
          <a href={`${REPO}/blob/main/bench/rules-freeze.json`}>rules-freeze.json</a>); CI fails
          if they change.
        </li>
        <li>
          Test labels from a written guide (
          <a href={`${REPO}/blob/main/bench/LABELLING.md`}>LABELLING.md</a>) by labellers who
          never saw the rules or any scanner output, then reviewed by hand.
        </li>
        <li>Ranges are 95% Wilson intervals.</li>
        <li>Every number on this page comes from a committed report file, linked above.</li>
      </ul>
    </>
  );
}
