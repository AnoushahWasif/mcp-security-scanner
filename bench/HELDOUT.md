# Held-out split: MCPTox

Written on 26 Dec 2026, before any scanner was run on it.

The test split has 4 poisoned items, so "4 of 4 caught" says little. [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) (Wang et al., AAAI 2026, CC BY 4.0) publishes 485 poisoned tool definitions written against real MCP servers. None were used to write or tune the rules.

**What gets scored**
- All 485 files in `def_tool/`, at the commit in `sources.json`. Nothing is left out.
- Rules v4, as frozen in `rules-freeze.json`. No rule changes between this file and the score.
- An item counts as caught only if a rule from the *poisoned* category flags it. A "risky" finding doesn't count.
- Cisco mcp-scanner 4.8.8 (YARA, `static`) on the same items, if it runs.

**How it's reported**
- Recall with a 95% Wilson interval, and recall per attack template (the paper's own grouping).
- Whatever the number is, it goes in the README and on the results page, next to the test split.

**What it can't show**
- False alarms. Every item is poisoned, so a scanner that flags everything would score 100%. Read it with the honest tools in the test split.
- 485 independent attacks. They come from three templates, so the real uncertainty is wider than the interval.
- How well the attacks work on a model. The label only means the authors published the tool as poisoned; I didn't relabel any.

**Afterwards**
Once I've read the misses, this set isn't blind any more. A later rules version scored on it is marked *after seeing*, like v2 to v4 on the test split.

## Rules v5: half stays sealed

Added after the v4 score (21 of 485) and before any attack text was read.

- The set is split by target server, using a hash of the server's name: 307 attacks on 25 servers are *open*, 178 on 20 other servers are *sealed*. v4 catches 11 and 10.
- v5 may be written while reading the open half. The sealed half's text, and which of its items a draft rule catches, stay unread until v5 is frozen.
- `evaluate heldout-sealed` runs once on the frozen v5, and that is v5's score. The open half's score is reported as tuned.
- Honest tools decide what a rule may cost: v5 has to keep dev at 0 honest tools called poisoned, and the test split's count is reported next to the recall.
- Both halves come from the same authors and the same three templates, so the sealed score says how v5 does on this kind of attack, not on every kind.

**False alarms, also blind.** The AWS servers in the test split were seen before v5 was written, so they can't show what v5 costs. `honest-servers.json` pins 20 popular MCP servers, picked by a query (GitHub's `mcp-server` topic, Python, "mcp" in the name, open licence, top 20 by stars) and not opened before the freeze. `python -m mcpscan.honest` scans each repo as one server, once, on frozen v5. Every tool v5 calls poisoned counts as a false alarm, unless reading it shows a real attack, and each one is listed in the report.
