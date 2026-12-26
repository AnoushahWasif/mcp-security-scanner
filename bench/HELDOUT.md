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
