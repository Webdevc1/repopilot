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

## Scanner on C and C++: held-out corpus

`python -m repopilot scan-bench --corpus benchmarks/scan_corpus_c --tools flawfinder`

12 labeled vulnerabilities across 12 small programs (a CGI tool, a socket server, an image loader,
a database client...), each with safe look-alikes. Measured in a Linux VM (Python 3.13,
tree-sitter 0.27, Flawfinder 2.0.20).

| Tool | Findings | Correct | False alarms | Missed | Precision | Recall | F1 | Time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RepoPilot (taint analysis) | 14 | 12 | 2 | 0 | 0.86 | 1.00 | **0.92** | 0.02s |
| Flawfinder (all findings) | 26 | 7 | 19 | 6 | 0.27 | 0.50 | 0.35 | 0.04s |
| Flawfinder (level 3+) | 10 | 5 | 5 | 6 | 0.50 | 0.50 | 0.50 | 0.04s |

RepoPilot false alarms: `cgi_ping.c:32` and `upload_server.cpp:21`. Both are calls guarded by a
validation function (`valid_host()`, a `..` check) that static analysis can't prove safe; LLM
triage (`scan --triage`) is the step meant for these. One finding has the right line but a
different CWE: `plugins.c:6` (loading a library from a path in an environment variable) is
labeled CWE-426 and reported as CWE-22.

The first run scored F1 0.93: 15 findings, 13 counted correct. One of the 13 was a "double free"
reported one line above the real use-after-free in `free_list.c` and counted only because the
scorer allows one line of slack. It was a scanner bug (after `n = n->next`, `n` still counted as
freed); it is fixed and covered by `test_following_next_loads_another_block`. That is the only
change made after seeing these results, and the table above is after it.

Flawfinder matches on risky function names, so it flags every `strcpy` and `system` whether or
not the data is attacker-controlled, and it can't see bugs that aren't one call: a user path
opened with `std::ifstream`, SQL built with `std::string`, a use after `free`.

## Scanner on C and C++: development cases

`python -m repopilot scan-bench --corpus tests/scan_cases_c --tools flawfinder`

| Tool | Findings | Correct | False alarms | Missed | Precision | Recall | F1 | Time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| RepoPilot (taint analysis) | 31 | 31 | 0 | 0 | 1.00 | 1.00 | 1.00 | 0.02s |
| Flawfinder (all findings) | 62 | 24 | 38 | 12 | 0.39 | 0.61 | 0.47 | 0.05s |
| Flawfinder (level 3+) | 37 | 20 | 17 | 13 | 0.54 | 0.58 | 0.56 | 0.05s |

As with Python, the scanner was built against these, so this shows it works as designed.

## Scanner on C and C++: NIST Juliet test suite

[Juliet 1.3 for C/C++](https://samate.nist.gov/SARD/test-suites/112) is NIST's standard set of
small programs for testing static analyzers (read from the
[arichardson/juliet-test-suite-c](https://github.com/arichardson/juliet-test-suite-c) mirror).
Each test case has a `bad` function with the flaw and `good` functions without it. Eight CWEs:
command injection (78), format string (134), relative and absolute path traversal (23, 36),
double free (415), use after free (416), mismatched release such as `delete` on `malloc`
memory (762) and `gets` (242).

Scoring, per test case: **detected** if a finding with the case's CWE is inside a bad function,
a **false alarm** if one is inside a good function. The last column counts cases where good
code got a finding with any other CWE. Cases are split by a hash of their name: 30% dev (used
while building the scanner) and 70% test, run once at the end.

`python benchmarks/juliet.py <juliet folder> --split test --tools flawfinder`

| CWE | Cases | Tool | Detected | False alarms | Recall | Precision | F1 | Good code flagged as another CWE |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 78 | 3,345 | RepoPilot | 3,345 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 78 | 3,345 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 3,345 |
| 134 | 2,037 | RepoPilot | 2,037 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 134 | 2,037 | Flawfinder | 1,531 | 1,531 | 0.75 | 0.50 | 0.60 | 2,037 |
| 23 | 1,692 | RepoPilot | 1,692 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 23 | 1,692 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 1,692 |
| 36 | 1,650 | RepoPilot | 1,650 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 36 | 1,650 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 1,650 |
| 415 | 662 | RepoPilot | 661 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 415 | 662 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 3 |
| 416 | 327 | RepoPilot | 325 | 0 | 0.99 | 1.00 | 1.00 | 1 |
| 416 | 327 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 16 |
| 762 | 2,493 | RepoPilot | 2,493 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 762 | 2,493 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 25 |
| 242 | 13 | RepoPilot | 13 | 0 | 1.00 | 1.00 | 1.00 | 0 |
| 242 | 13 | Flawfinder | 0 | 0 | 0.00 | - | 0.00 | 13 |
| **all** | **12,219** | RepoPilot | **12,216** | **0** | **1.00** | **1.00** | **1.00** | 1 |
| **all** | **12,219** | Flawfinder | 1,531 | 1,531 | 0.13 | 0.50 | 0.20 | 8,781 |

The dev split (5,264 cases) scores 5,262 detected, 0 false alarms. RepoPilot took about two
minutes for all 12,219 test cases.

Read this with care:
- **Juliet is generated from templates.** Each flaw comes in dozens of control- and data-flow
  variants (`if (1)`, global flags, loops, function pointers, data passed through another file).
  Splitting by case name keeps the same templates on both sides, so the held-out score shows the
  scanner handles those variants; it does not mean real code scores 1.00. The hand-written corpus
  above is the better guide for real code.
- **The five misses** (3 test, 2 dev) are C++ classes that copy a pointer member through a
  compiler-generated copy constructor or assignment operator (`no_copy_const`,
  `no_assignment_op`, `operator_equals`), and `new_delete_array_class` variants 63 and 64, which
  pass the data by pointer to a function in another file. The one other-CWE alarm is in
  `operator_equals_01`'s good code.
- **Flawfinder is a different kind of tool.** It lists risky calls for a person to review; it
  doesn't follow data. On command injection it does flag the line `#define EXECL execl`, but that
  line is outside every function, so function-level scoring can't credit it, and it can't tell bad
  code from good. Its large last column is mostly low-level hints such as fixed-size buffers
  (CWE-119/120) and `strlen` (CWE-126), which appear in good and bad code alike.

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

## Self-improving search on C and C++

Same script and method, run on two well-known codebases cloned from GitHub:
[LevelDB](https://github.com/google/leveldb) (C++, commit `2946558`, Nov 2026) and
[Lua](https://github.com/lua/lua) (C, commit `febad3d`, Dec 2026). Measured in a Linux VM
(Python 3.13, tree-sitter 0.27).

`python benchmarks/search_improve_demo.py <leveldb> <lua>`

| Codebase | Chunks | Questions (train / dev / test) | Test MRR | Test hit@1 | Test recall@5 |
| --- | --- | --- | --- | --- | --- |
| LevelDB (C++) | 1,525 | 293 (162 / 62 / 69) | 0.838 -> **0.914** | 75% -> **87%** | 94% -> 97% |
| Lua (C) | 1,694 | 400 (236 / 87 / 77) | 0.625 -> **0.908** | 40% -> **84%** | 95% -> 97% |

Read these with three caveats:
- Round 1 on both codebases is the same change the loop made for Python: turning off the
  name-match boost. That default is simply bad for docstring-style questions, so part of the gain
  is fixing a default; later rounds (Lua: vector weight x0.5 twice) are smaller.
- Docstring questions share words with the code, so they are easy; LLM-written questions
  (`evalset --llm`) are the harder, more honest test.
- The test splits are small (69 and 77 questions).

Most C++ projects document a function on its declaration in the header, not on the definition
in the .cc file. Carrying that comment over to the definition (matched by qualified name) raised
LevelDB's documented definitions from 137 to 308.

**Parsing real code.** tree-sitter never runs the preprocessor, so annotation and export macros
(`GUARDED_BY(mu)`, `LEVELDB_EXPORT`, `LUAI_FUNC`) are blanked in place first. Lines left with
parse errors: LevelDB 42 of 28,971 (0.14%), Lua 198 of 34,365 (0.58%, of which 111 are in the
test file `ltests.c`). The rest are macros that take a type, like `cast(lua_State *, x)`, and
`#if` inside an initializer list. tree-sitter recovers locally, so the surrounding code is still
read.

## Coding agent

`python -m repopilot bench --suite all --check`: all 16 built-in tasks are valid. Each task's
hidden tests fail on the buggy code and pass with the reference fix. CI checks this on Linux and
Windows, and inside the Docker sandbox.

Python tasks (`--suite python`, run with pytest):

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

C++ tasks (`--suite cpp`, each built and run by its own `run_tests.py` with g++, clang++ or MSVC):

| Task | What's wrong |
| --- | --- |
| cpp-ring-buffer-full | the oldest value isn't dropped once the buffer is full |
| cpp-average-overflow | the sum is an `int` and overflows |
| cpp-split-empty-fields | empty fields between separators are dropped |
| cpp-lru-recency | `get` doesn't move the key to the front |
| cpp-utf8-length | counts bytes instead of characters, and cuts characters in half |
| cpp-matrix-multiply | indexes `b[j][k]` instead of `b[k][j]` |
| cpp-trim-all-spaces | `std::out_of_range` on an empty or all-space string |
| cpp-bank-transfer-cross-file | a transfer can overdraw; the fix spans two classes in two files |

**Tasks mined from a real C++ project.** On [LevelDB](https://github.com/google/leveldb)'s 450
commits the miner found 18 bug-fix candidates (a fix to 1-3 source files that also changes
tests). With a CMake test command (`cmake -S . -B build && cmake --build build && ctest
--test-dir build`) only the 2019-era commits can build at all, since older ones used a Makefile.
One passed validation, with its tests failing before the fix and passing after it:
`20fb601a` "Fix snapshot compaction bug". The whole run took 14 minutes on 2 CPU cores: each
candidate that builds is compiled and runs all 30 of LevelDB's tests twice. One caveat: an earlier run, made
while the machine was busy with other jobs, rejected the same commit, and I didn't capture why, so
treat validation of a large test suite as possibly flaky under load.

    python -m repopilot mine <leveldb clone> --out mined_tasks --test-cmd "cmake -S . -B build -DLEVELDB_BUILD_BENCHMARKS=OFF && cmake --build build -j2 && ctest --test-dir build"

The resolve rate depends on the connected model. `run_agent_bench.bat` runs all 16 tasks with
`qwen2.5-coder:7b` on Ollama (local GPU); fill in the table from your runs:

`python -m repopilot bench --suite all` (and `-n 3` for best-of-3)

| Model | Resolved (n=1) | Python | C++ | Avg steps | Tokens per task |
| --- | --- | --- | --- | --- | --- |
| qwen2.5-coder:7b (Ollama, Q4_K_M, 24k context, RTX 4060 Laptop 8 GB) | **3/16 (19%)** | 3/8 | 0/8 | 20.0 | 77,165 |
| same model, after the guards below (run 2) | **4/16 (25%)** | 2/8 | 2/8 | 13.1 | 33,570 |
| same model, after the run 2 fixes (run 3, see the note on the cache) | **5/16 (31%)** | 3/8 | 2/8 | 13.8 | (not comparable) |

Run on 23 Dec 2026 with `run_agent_bench.bat`: 53 minutes of agent time, with the model fully
on the GPU (5.9 GB). Solved: paginate-off-by-one, leap-year-century, slugify-punctuation.
Why the other 13 failed, from the saved trajectories:
- **6 wrong fixes declared done.** The model's change passed the visible tests, so it finished,
  and the hidden tests caught it. In cpp-average-overflow it kept the `int` sum, so the overflow
  stayed. In cpp-bank-transfer-cross-file it patched `transfer()` but not `withdraw()`, whose
  contract is written in the header.
- **7 ran out of 30 steps, mostly repeating one failed action.** It sent the same refused edit
  27 times (cpp-matrix-multiply: `x == {{1, 2}}` isn't valid C++, and the syntax check said so).
  It ran `python -c "...; ..."` 15 times, which the sandbox wrongly refused because of the `;`
  inside the quotes, a RepoPilot bug (deep-merge-nested). It sent 13 replies that weren't JSON
  (invoice-rounding-cross-file), and 14 edits whose text wasn't in the file because it had put a
  multi-line function on one line (cpp-lru-recency).
- 2 of the 3 solved tasks also used all 30 steps: the fix came early, then the model wandered.
- It edited visible tests in 3 tasks despite being told not to; scoring overwrites them with the
  hidden tests, so this can't fake a pass.

The harness worked on Windows throughout: g++ built every task, and the syntax check refused
only edits that the compiler would also reject.

**Changes after this run** (see "Guards for small models" in `docs/ARCHITECTURE.md`): whitespace-
and indentation-tolerant edits, quoted shell operators and `&&` allowed, "did you mean" for
missing files, warnings and a stop for repeated actions, a check before finishing, and hints when
tests pass or pytest finds no tests. The model, tasks and scoring are unchanged, so a second run
measures the harness alone.

Replaying the first run's actions through the new tools (same actions, so only an estimate of
what changes): 33 of its 69 refused edits would now apply, all in cpp-lru-recency and
mutable-default-tags; the other 36 were real syntax errors and are still refused. All 15 refused
commands would now run, and 23 of the 26 edits or reads of a file that doesn't exist now name the
right file.

**Run 2** (24 Dec 2026, same model, tasks and scoring; only the harness changed): **4/16**.

| | Run 1 | Run 2 |
| --- | --- | --- |
| Solved | 3/16 | 4/16 |
| Average steps | 20.0 | 13.1 |
| Tasks that used all 30 steps | 9 | 2 |
| Average time per task | 197 s | 79 s |
| Tokens per task | 77,165 | 33,570 |

Gained cpp-utf8-length and cpp-trim-all-spaces, lost slugify-punctuation. With one attempt per
task, one task either way is within run-to-run noise, so this run doesn't show that the guards
solve more tasks. What it does show is that they stop the wasted work: the agent used 60% less
time and 57% fewer tokens, and only 2 tasks ran out of steps instead of 9. The repeat guard ended
5 attempts early. The model still started 13 of 16 tasks by editing a file that doesn't exist;
in 11 of them the error now named the right file.

Two new problems, both visible in the trajectories:
- **slugify-punctuation**: every line break in the replacement arrived as the two characters `\`
  and `n` (escaped twice in the JSON), so each attempt was a syntax error. The fix itself was
  right.
- **parse-duration-units**: the edit replaced only the `def` line with a whole new function, so the
  old body stayed below it. The same edit was then applied 4 more times, stacking copies.

**Changes after run 2**: `\n` typed instead of line breaks is converted when the edit fails
otherwise. An edit whose new text is already in the file is refused as already applied. When the
old text is a function's first line and the new text is the whole function, the whole function is
replaced. That happens only when nothing else makes sense: the new body ends in `return` (Python)
or closes the function's brace (C/C++). Unusable replies are now saved in the trajectory, so the
next "not JSON" failures can be read.

Replaying run 2's edits through these changes: slugify-punctuation's own edits now pass its hidden
tests, and the 4 passing tasks still pass. That's 5/16 for the same actions, an estimate until the
next real run.

**Run 3** (24 Dec 2026, same model, tasks and scoring): **5/16**, matching the replay estimate.
slugify-punctuation is now solved, and the 4 tasks solved in run 2 still are.

This run reused saved replies: RepoPilot caches the model's reply to an identical request (at
temperature 0 the model would give the same answer anyway). 159 of the 221 replies came from
run 2's cache, all of them in conversations the new fixes didn't change; all 8 C++ tasks were
pure replays. So run 3 shows what the fixes change when the model behaves exactly as before. It
doesn't measure run-to-run variation, and its time and token figures count only the 62 new
replies, so they can't be compared with runs 1 and 2. `run_agent_bench.bat` now passes
`--no-cache`, so the next run asks the model every time, and the summary says how many replies
were reused.

The laptop's `run_checks.bat` showed 3 failing tests: 89 of 92 passed. The failures were in the
tests that create throwaway git repos. The laptop's git signs every commit, and signing can't
prompt from inside a test, so each commit failed. The tests now ignore personal git settings.
Everything else matched: all 16 tasks validate, and both scanner tables are the same as above.
