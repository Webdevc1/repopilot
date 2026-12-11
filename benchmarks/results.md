# RepoPilot results

Measured in a Linux VM (Python 3.10, Bandit 1.9.4). Re-run any of these yourself; the commands are given.

## Scanner: held-out corpus

`python -m repopilot scan-bench --corpus benchmarks/scan_corpus --tools bandit`

18 labeled vulnerabilities across 13 files, plus safe look-alikes.

| Tool | Findings | Correct | False alarms | Missed | Precision | Recall | F1 | Time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RepoPilot (taint analysis) | 19 | 17 | 2 | 1 | 0.89 | 0.94 | 0.92 | 0.14s |
| Bandit (all findings) | 22 | 14 | 8 | 4 | 0.64 | 0.78 | 0.70 | 0.60s |
| Bandit (medium+ severity) | 18 | 14 | 4 | 4 | 0.78 | 0.78 | 0.78 | 0.39s |

RepoPilot false alarms: flask_files.py:26, webhooks.py:27.
RepoPilot missed: class_based.py:14.

Why each RepoPilot mistake happened:
- `flask_files.py:26`: `send_from_directory` was treated as a file-path sink, but Flask makes it
  safe against `../` itself. Fix: drop it from the sink list.
- `webhooks.py:27`: the URL is checked against an allow-list first. Static analysis can't prove
  that; LLM triage (`scan --triage`) is the step meant to catch it.
- `class_based.py:14`: the input is stored on `self` in `__init__` and used in another method.
  Tracking state across methods is the next feature to build.

Bandit matches on dangerous function names, so it flags safe calls (`subprocess.run([...])`, a
quoted command) and misses flows it can't see (path traversal through `open`, template injection,
open redirect).

## Scanner: development cases

`python -m repopilot scan-bench --corpus tests/scan_cases --tools bandit`

| Tool | Findings | Correct | False alarms | Missed | Precision | Recall | F1 | Time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RepoPilot (taint analysis) | 18 | 18 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.14s |
| Bandit (all findings) | 26 | 12 | 14 | 6 | 0.46 | 0.67 | 0.55 | 0.37s |
| Bandit (medium+ severity) | 19 | 12 | 7 | 6 | 0.63 | 0.67 | 0.65 | 0.33s |

The scanner was built against these cases, so its perfect score here shows it works as designed,
not how it generalizes. The held-out corpus above is the number to quote.

## Self-improving search

`python benchmarks/search_improve_demo.py <folder>`, run on a copy of seven standard-library
packages (`asyncio`, `email`, `http`, `json`, `logging`, `urllib`, `xml/etree`): 2,163 chunks and
400 docstring questions, split 226 train / 99 dev / 75 test.

| Round | Change | Train MRR | Dev MRR | Promoted |
| --- | --- | --- | --- | --- |
| 0 | baseline | 0.739 | 0.749 | yes |
| 1 | name-match weight 0.0 | 0.872 | 0.872 | yes |
| 2 | vector weight x0.5 | 0.900 | 0.898 | yes |
| 3 | vector weight x0.5 | 0.918 | 0.922 | yes |
| 4 | vector weight x0.5 | 0.923 | 0.934 | yes |

Held-out test: MRR 0.834 -> **0.929**, hit@1 0.733 -> **0.880**, recall@5 0.960 -> 0.987.

Docstring questions share words with the code, so the loop learned to trust keywords more. With
LLM-written questions (`evalset --llm`), which describe behaviour without naming things, the
learned query expansions and query rewriting matter more. The unit test
`test_improvement_loop_promotes_only_what_helps_on_dev` shows the expansion learner closing
exactly that kind of vocabulary gap (`delete -> purge`).

## Coding agent

`python -m repopilot bench --check`: all 8 built-in tasks are valid. Each task's hidden tests
fail on the buggy code and pass with the reference fix.

| Task | What's wrong |
| --- | --- |
| paginate-off-by-one | 1-based pages computed as 0-based |
| parse-duration-units | only one unit supported; needs `1h2m3s` |
| mutable-default-tags | shared mutable default argument |
| leap-year-century | missing the 100/400 rules |
| deep-merge-nested | shallow merge that also mutates its input |
| slugify-punctuation | punctuation and repeated dashes left in |
| lru-recency | `get` doesn't refresh recency |
| invoice-rounding-cross-file | truncation instead of half-up rounding, across two files |

The resolve rate depends on the connected model. Fill this in from your own runs:

`python -m repopilot bench` (and `-n 3` for best-of-3)

| Model | Resolved (n=1) | Resolved (best of 3) | Avg steps | Tokens per task |
| --- | --- | --- | --- | --- |
| (your model) | | | | |
