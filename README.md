# RepoPilot

[![tests](https://github.com/Webdevc1/repopilot/actions/workflows/tests.yml/badge.svg)](https://github.com/Webdevc1/repopilot/actions/workflows/tests.yml)

A self-hosted AI software engineer for **Python, C/C++ and JavaScript/TypeScript** repositories.
Point it at a repo and it can:

| Part | What it does | Try it |
| --- | --- | --- |
| **Code search + Q&A** | Finds the code that answers a question (hybrid keyword + vector search over functions, classes and methods), and answers with citations to exact lines. | `python -m repopilot ask . "where do we retry failed requests?"` |
| **Self-improving search** | Measures its own search quality, learns from the questions it got wrong, and keeps a change only if it helps on questions it wasn't tuned on. | `python -m repopilot improve . --evalset ev.jsonl` |
| **Coding agent** | Takes an issue, explores the repo, edits code in a sandboxed copy (every edit syntax-checked), builds and runs the tests, and hands back a diff. | `python -m repopilot fix . "average() is off by one" --test-cmd "pytest -q"` |
| **Vulnerability scanner** | Follows untrusted input through functions and files to dangerous calls. Python: SQL, shell, eval, pickle, files, HTTP. C/C++: command injection, format strings, path traversal, buffer overflows, use after free, double free, mismatched `new`/`free`. JS/TS (Node, Express, Electron, browser): commands, eval, SQL, NoSQL, paths, XSS, open redirect, SSRF, ReDoS, XXE, unsafe Electron settings. Outputs SARIF; an LLM can triage findings and propose fixes that are checked by re-scanning. | `python -m repopilot scan . --sarif out.sarif` |

They are joined by one pipeline: **issue -> agent fix -> tests -> security check of the changed
files -> pull-request description** (and optionally a branch + `gh pr create`). A fix that adds a
vulnerability is blocked.

The model is anything with an OpenAI-compatible API: your own **ServeLLM** server, or Groq,
OpenRouter, Gemini or OpenAI. Search and scanning need no model at all.

C, C++, JavaScript and TypeScript are read with [tree-sitter](https://tree-sitter.github.io/), so
no compiler, build or `npm install` is needed to search or scan them.

## Results so far

All numbers below were produced by the code in this repo; `benchmarks/results.md` has the
commands, the full tables and the caveats.

**JavaScript/TypeScript scanner** on a held-out labeled corpus (`benchmarks/scan_corpus_js`, 20
vulnerabilities in Express, Electron, browser, CLI and TypeScript code), first run:

| Tool | Precision | Recall | F1 |
| --- | --- | --- | --- |
| RepoPilot (taint analysis) | **0.90** | **0.95** | **0.93** |
| njsscan 1.0 (all findings) | 0.64 | 0.35 | 0.45 |
| ESLint security plugin 4.2 (recommended) | 0.67 | 0.30 | 0.41 |

On the documented vulnerabilities of two deliberately vulnerable apps, **DVNA and OWASP NodeGoat**,
it found 9 of 13 on its first run and 12 of 13 after three rules were added (njsscan 8, ESLint 4).
On ordinary code (axios, Vue core, NestJS: 2,000+ files) it reports nothing.

**C/C++ scanner vs Flawfinder** on a held-out labeled corpus (`benchmarks/scan_corpus_c`, 12 real
vulnerabilities plus safe look-alikes, written separately from the scanner's own test cases):

| Tool | Precision | Recall | F1 |
| --- | --- | --- | --- |
| RepoPilot (taint + memory analysis) | **0.86** | **1.00** | **0.92** |
| Flawfinder 2.0 (level 3+) | 0.50 | 0.50 | 0.50 |
| Flawfinder 2.0 (all findings) | 0.27 | 0.50 | 0.35 |

**NIST Juliet 1.3** (C/C++), 8 CWEs, the 70% of test cases held out while building the scanner:
RepoPilot detected **12,216 of 12,219** with **0 false alarms** in the safe versions; Flawfinder
detected 1,531 with 1,531 false alarms. Juliet is generated from templates, so this shows the
scanner handles its control- and data-flow variants, not that real code would score this well:
the corpus above is the better guide.

**Python scanner vs Bandit** on a held-out labeled corpus (`benchmarks/scan_corpus`, 18 real
vulnerabilities plus safe look-alikes):

| Tool | Precision | Recall | F1 |
| --- | --- | --- | --- |
| RepoPilot (taint analysis) | **0.89** | **0.94** | **0.92** |
| Bandit 1.9 (medium+ severity) | 0.78 | 0.78 | 0.78 |
| Bandit 1.9 (all findings) | 0.64 | 0.78 | 0.70 |

**Self-improving search**, held-out test questions, before and after the loop:

| Codebase | Test MRR | Test hit@1 |
| --- | --- | --- |
| Python standard library (7 packages, 2,163 chunks) | 0.834 -> **0.929** | 73% -> **88%** |
| [LevelDB](https://github.com/google/leveldb) (C++, 1,525 chunks) | 0.838 -> **0.914** | 75% -> **87%** |
| [Lua](https://github.com/lua/lua) (C, 1,694 chunks) | 0.625 -> **0.908** | 40% -> **84%** |
| [axios](https://github.com/axios/axios) (JS, 2,417 chunks) | 0.892 -> **0.962** | 81% -> **92%** |
| [Vue core](https://github.com/vuejs/core) (TS, 4,366 chunks) | 0.753 -> **0.929** | 61% -> **90%** |

**Coding agent**: the benchmark is built and self-checked: 8 Python and 8 C++ bug-fix tasks with
hidden tests, plus tasks mined from any repo's git history. Every task's hidden tests fail before
the fix and pass with the reference fix. The resolve rate depends on the model you connect, so run
it with yours: `python -m repopilot bench --suite all`.

## Setup (Windows, Anaconda Prompt)

```bat
cd C:\The_5_Seas\repopilot
conda activate servellm
pip install -r requirements.txt
python -m pytest -q
```

Then copy `.env.example` to `.env` and fill in one provider (ServeLLM needs no key).
`run_checks.bat` runs the tests and every offline benchmark and writes `check_output.txt`.
`run_agent_bench.bat` runs the coding agent on the built-in tasks with a local model
(`qwen2.5-coder:7b` through [Ollama](https://ollama.com), on your GPU) and writes the score to
`benchmarks\agent_run\summary.md`.

The C++ agent tasks need a C++ compiler: g++, clang++, or MSVC's `cl` from a Visual Studio
developer prompt. Without one, those tests skip themselves. On Windows, one way to get g++ is
`winget install --id BrechtSanders.WinLibs.POSIX.UCRT -e`. Searching and scanning C/C++ need
no compiler.

The scanner compares itself with two JavaScript tools if you have them. njsscan comes from pip
(`pip install njsscan`). For ESLint, install it with its security plugin in a folder of its own
(`npm i eslint@9 eslint-plugin-security @typescript-eslint/parser globals`) and set
`REPOPILOT_ESLINT_DIR` to that folder. Without either, those rows are skipped. RepoPilot itself
needs neither Node nor npm.

The agent edits a copy of your repo and runs commands there. With Docker running and the sandbox
image built (`docker build -t repopilot-sandbox docker`), those commands run in a container with
no network; otherwise they run as plain processes with an allow-list of programs.

## Commands

```bat
:: search and Q&A (Python, C/C++, JavaScript/TypeScript)
python -m repopilot index C:\path\to\repo
python -m repopilot search C:\path\to\repo "parse the config file"
python -m repopilot ask C:\path\to\repo "how are retries handled?" --rewrite multi

:: measure and improve search
python -m repopilot evalset C:\path\to\repo --llm --out ev.jsonl
python -m repopilot eval C:\path\to\repo --evalset ev.jsonl
python -m repopilot improve C:\path\to\repo --evalset ev.jsonl --with-llm

:: agent and pipeline
python -m repopilot fix C:\path\to\repo "describe the bug" --test-cmd "pytest -q" -n 3
python -m repopilot fix C:\path\to\cpp\repo "describe the bug" --test-cmd "make test"
python -m repopilot fix C:\path\to\repo "describe the bug" --test-cmd "pytest -q" --apply --pr

:: security
python -m repopilot scan C:\path\to\repo --sarif out.sarif
python -m repopilot scan C:\path\to\repo --triage --fix
python -m repopilot scan C:\path\to\js\repo --include-tests
python -m repopilot scan-bench --corpus benchmarks/scan_corpus --tools bandit
python -m repopilot scan-bench --corpus benchmarks/scan_corpus_c --tools flawfinder
python -m repopilot scan-bench --corpus benchmarks/scan_corpus_js --tools eslint,njsscan
python benchmarks/js_apps.py --dvna C:\path\to\dvna --nodegoat C:\path\to\NodeGoat
python benchmarks/juliet.py C:\path\to\juliet --split test --tools flawfinder

:: agent benchmark
python -m repopilot bench --suite all --check
python -m repopilot bench --suite cpp -n 3 --predictions preds.jsonl
python -m repopilot mine C:\path\to\python\repo --out mined_tasks
python -m repopilot mine C:\path\to\cpp\repo --out mined_tasks --test-cmd "make test"
python -m repopilot bench --tasks mined_tasks
```

## Layout

```
repopilot/
  llm.py, config.py        OpenAI-compatible client (cache, retries, token counts), FakeLLM for tests
  repo/                    file walking, chunking (Python ast; C/C++, JS/TS tree-sitter), repo map (PageRank)
  search/                  tokenizer, BM25, embeddings, hybrid index with rank fusion
  ask/                     RAG with citations, eval sets, metrics, the self-improvement loop
  agent/                   sandboxed workspace, tools, agent loop, best-of-n
  scan/                    Python, C/C++ and JS/TS taint rules and analysis, SARIF, LLM triage and verified fixes
  bench/                   Python and C++ tasks with hidden tests, runner, git-history miner, SWE-bench export
  pipeline.py              issue -> PR
  scan_bench.py            precision/recall vs Bandit, Flawfinder, ESLint, njsscan and Semgrep
  cli.py                   python -m repopilot ...
tests/                     124 tests, all offline (scripted fake model)
benchmarks/                held-out scanner corpora (Python, C/C++, JS/TS), Juliet and DVNA/NodeGoat scorers, demo scripts, results
docs/ARCHITECTURE.md       how each part works and why
```
