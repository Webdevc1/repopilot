# RepoPilot

A self-hosted AI software engineer. Point it at a Python repository and it can:

| Part | What it does | Try it |
| --- | --- | --- |
| **Code search + Q&A** | Finds the code that answers a question (hybrid keyword + vector search over functions and classes), and answers with citations to exact lines. | `python -m repopilot ask . "where do we retry failed requests?"` |
| **Self-improving search** | Measures its own search quality, learns from the questions it got wrong, and keeps a change only if it helps on questions it wasn't tuned on. | `python -m repopilot improve . --evalset ev.jsonl` |
| **Coding agent** | Takes an issue, explores the repo, edits code in a sandboxed copy, runs the tests, and hands back a diff. | `python -m repopilot fix . "average() is off by one" --test-cmd "pytest -q"` |
| **Vulnerability scanner** | Follows untrusted input (request params, argv, ...) through functions and files to dangerous calls (SQL, shell, eval, pickle, open, HTTP). Outputs SARIF; an LLM can triage findings and propose fixes that are checked by re-scanning. | `python -m repopilot scan . --sarif out.sarif` |

They are joined by one pipeline: **issue -> agent fix -> tests -> security check of the changed
files -> pull-request description** (and optionally a branch + `gh pr create`). A fix that adds a
vulnerability is blocked.

The model is anything with an OpenAI-compatible API: your own **ServeLLM** server, or Groq,
OpenRouter, Gemini or OpenAI. Search and scanning need no model at all.

## Results so far

All numbers below were produced by the code in this repo (see `benchmarks/results.md` for how).

**Scanner vs Bandit** on a held-out labeled corpus (`benchmarks/scan_corpus`, 18 real
vulnerabilities plus safe look-alikes, written separately from the scanner's own test cases):

| Tool | Precision | Recall | F1 |
| --- | --- | --- | --- |
| RepoPilot (taint analysis) | **0.89** | **0.94** | **0.92** |
| Bandit 1.9 (medium+ severity) | 0.78 | 0.78 | 0.78 |
| Bandit 1.9 (all findings) | 0.64 | 0.78 | 0.70 |

**Self-improving search** on 2,163 chunks of real code (Python's own `asyncio`, `email`, `http`,
`json`, `logging`, `urllib`, `xml.etree`), 400 questions, tuned on train, gated on dev:

| | Baseline | After 4 rounds |
| --- | --- | --- |
| Held-out test MRR | 0.834 | **0.929** |
| Held-out test hit@1 | 73% | **88%** |

**Coding agent**: the benchmark (8 bug-fix tasks with hidden tests, plus tasks mined from any
repo's git history) is built and self-checked; every task's hidden tests fail before the fix and
pass with the reference fix. The resolve rate depends on the model you connect, so run it with
yours: `python -m repopilot bench`.

## Setup (Windows, Anaconda Prompt)

```bat
cd C:\The_5_Seas\repopilot
conda activate servellm
pip install -r requirements.txt
python -m pytest -q
```

Then copy `.env.example` to `.env` and fill in one provider (ServeLLM needs no key).

## Commands

```bat
:: search and Q&A
python -m repopilot index C:\path\to\repo
python -m repopilot search C:\path\to\repo "parse the config file"
python -m repopilot ask C:\path\to\repo "how are retries handled?" --rewrite multi

:: measure and improve search
python -m repopilot evalset C:\path\to\repo --llm --out ev.jsonl
python -m repopilot eval C:\path\to\repo --evalset ev.jsonl
python -m repopilot improve C:\path\to\repo --evalset ev.jsonl --with-llm

:: agent and pipeline
python -m repopilot fix C:\path\to\repo "describe the bug" --test-cmd "pytest -q" -n 3
python -m repopilot fix C:\path\to\repo "describe the bug" --test-cmd "pytest -q" --apply --pr

:: security
python -m repopilot scan C:\path\to\repo --sarif out.sarif
python -m repopilot scan C:\path\to\repo --triage --fix
python -m repopilot scan-bench

:: agent benchmark
python -m repopilot bench --check
python -m repopilot bench -n 3 --predictions preds.jsonl
python -m repopilot mine C:\path\to\some\repo --out mined_tasks
python -m repopilot bench --tasks mined_tasks
```

## Layout

```
repopilot/
  llm.py, config.py        OpenAI-compatible client (cache, retries, token counts), FakeLLM for tests
  repo/                    file walking, AST chunking, repo map (PageRank over definitions)
  search/                  tokenizer, BM25, embeddings, hybrid index with rank fusion
  ask/                     RAG with citations, eval sets, metrics, the self-improvement loop
  agent/                   sandboxed workspace, tools, agent loop, best-of-n
  scan/                    taint rules, analysis, SARIF, LLM triage and verified fixes
  bench/                   tasks with hidden tests, runner, git-history miner, SWE-bench export
  pipeline.py              issue -> PR
  scan_bench.py            precision/recall vs Bandit and Semgrep
  cli.py                   python -m repopilot ...
tests/                     33 tests, all offline (scripted fake model)
benchmarks/                held-out scanner corpus, demo scripts, results
docs/ARCHITECTURE.md       how each part works and why
```
