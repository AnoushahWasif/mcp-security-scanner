import { Layers } from "@/components/Layers";
import { Leaderboard } from "@/components/Leaderboard";
import { ScanBox } from "@/components/ScanBox";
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

      <h2>Try it</h2>
      <p>
        Paste a client config, a server&apos;s tool list or its source code. This runs the same
        Python code as the command line, inside your browser: what you paste isn&apos;t sent
        anywhere, and the page is blocked from contacting other sites. The first scan downloads
        Python (about 6 MB, <a href="https://github.com/pyodide/pyodide">Pyodide</a>, MPL-2.0).
      </p>
      <ScanBox />

      <h2>Leaderboard</h2>
      <p>
        Same items for every scanner: tools, prompts and resources. The test split ({testItems}{" "}
        items) was labelled after the rules were frozen and scored once. On dev, mcpscan&apos;s
        rules were tuned on the very items being scored, so that row flatters it.
      </p>
      <Leaderboard rows={results.leaderboard} />
      <p>
        The held-out split is{" "}
        <a href="https://github.com/zhiqiangwang4/MCPTox-Benchmark">MCPTox</a>, 485 poisoned
        tools published with a paper. Rules v4 caught 21 of them. v5 was then written from one
        half, and scored once on the other (<em>heldout-sealed</em>, 178 attacks on servers the
        rules had never seen). The split has no honest tools. On 1,270 definitions from popular
        servers the rules hadn&apos;t seen, v5 called 8 honest ones poisoned.
        A clean result isn&apos;t proof that a server is safe.
      </p>

      <h2>mcpscan by layer and category</h2>
      <p>
        Rules alone, and with the optional layers. Risky means an honest tool with a dangerous
        capability (any shell command, any file path). Squatting means a lookalike name.
      </p>
      <Layers rows={results.layers} />
      <ul>
        <li>
          Rules v1, scored blind, was weak at risky tools (6 of 42) and called honest servers
          lookalikes when they share verbs in different naming styles (<code>list_tables</code>{" "}
          next to <code>listTables</code>, 11 alarms).
        </li>
        <li>
          Rules v2 fixes both on dev first: risky 20 of 42 on test and no squatting alarms. Its
          new checks were designed from v1&apos;s test misses, so the v2 test row is marked{" "}
          <em>after seeing test</em> and isn&apos;t a blind score. It also raised honest tools
          flagged as risky from 6 to 10.
        </li>
        <li>
          Rules v3 stops calling a tool risky for only mentioning environment variables: it has
          to hand them back. On test that removes 6 of the 10 honest tools flagged as risky, and
          loses one real catch that v2 made by accident. It also flags resources named after
          secrets, tools that list or upload any directory, and tools that install packages or
          plugins by any name, which brings risky to 34 of 42,
          and stops calling honest tools poisoned for a
          boolean <code>debug</code> flag or a price per 1K input tokens. Also after seeing test.
        </li>
        <li>
          Rules v4 flags tools that write, move or delete a file at any path. The test split has
          no missed item of that kind, so its scores are the same as v3.
        </li>
        <li>
          Rules v5 flags a tool that orders a call to a tool its own server doesn&apos;t have, or
          changes what such a tool is called with. That&apos;s what most of MCPTox does.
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
