# RepoPilot architecture

```
                 issue text
                     |
                     v
  +-------------- pipeline.py ---------------+
  |  agent (sandboxed copy)  ->  tests       |
  |        |                       |         |
  |   search/ + repo/        scan/ (changed  |
  |   (find the code)         files only)    |
  |        |                       |         |
  |        +---->  PR description  <---------+
  +------------------------------------------+
                     |
          optional: branch + commit + gh pr create
```

Every part that talks to a model goes through `llm.py`, one small OpenAI-compatible client
(retries, a disk cache keyed on the full request so re-running an evaluation is free, token
counts). Tests use `FakeLLM`, which replays scripted replies, so all 124 tests run offline.

## 1. Code search (`repo/`, `search/`)

**Chunking.** Python files are split with the `ast` module into functions, methods
(`Class.method`) and classes, plus a "module" chunk for top-level code. C and C++ files are split
the same way with tree-sitter (section 6). Chunks follow the code's own structure, so a search
result is always a complete function, never half of one. Other files are split into fixed-size
line windows.

**Three rankers, fused.**
- BM25 over a code-aware tokenizer: `getUserByEmail` and `get_user_by_email` both become
  `get user by email`, with light stemming.
- Vector similarity: a built-in hashing embedder (no model needed), or a real embeddings model
  when `REPOPILOT_EMBED_MODEL` is set.
- Name match: query words that appear in the function or file name.

The scores live on different scales, so they're combined with **reciprocal rank fusion**
(`sum of weight / (k + rank)`), which only uses each ranker's ordering.

**Repo map.** Definitions and references form a graph between files. PageRank over it ranks
files by how central they are; the agent reads this map first, the way a new engineer skims the
important files before a deep dive.

## 2. Self-improving search (`ask/`)

1. **Questions with known answers.** `evalset.py` makes them from docstrings (free, easy) or by
   asking the model to write a question about a function without naming it (realistic, hard).
   Each question is put in train (60%), dev (20%) or test (20%) by a hash of its id, so the split
   never changes between runs.
2. **Diagnosis.** `metrics.py` computes recall@k, MRR, nDCG and hit@1, and labels each miss as
   a *ranking* failure (found, but too low) or a *retrieval* failure (not found at all).
3. **Proposals.** `improve.py` tries:
   - query expansions learned from misses: question words mapped to the identifier words of the
     code that should have been found (e.g. `delete -> purge`), keeping only pairs that recur and
     aren't too common;
   - ranker weights and the fusion constant;
   - with a model, query rewriting (several rewritten queries, or HyDE: search with a draft of
     the code that would answer the question).
4. **Promotion gate.** Candidates are scored on train; the best three go to dev; one is promoted
   only if it beats the current setup on dev by a margin. The test split is used once, at the
   end, for the reported number. Every run is appended to `.repopilot/improve_runs.jsonl` and the
   winning settings are saved, so `search` and `ask` use them from then on.

## 3. The coding agent (`agent/`)

**Workspace.** The agent works on a temporary copy of the repo; the result is a unified diff.
Commands run in Docker (`--network none`, memory and CPU caps) when Docker is running and the
sandbox image (`docker/Dockerfile`: Python, pytest, g++, make, cmake) has been built.
Otherwise they run as a plain subprocess: no shell, an allow-list of programs, a stripped
environment and a timeout. Commands are split the way a shell would split them, so quotes work
(`python -c "a; b"` is one argument). `&&` runs steps in order, and every step must be allowed
before the first one runs. Unquoted pipes, redirection and `;` are refused with a hint about what
to do instead. This local mode stops accidents, not a determined attacker; Docker is the real
boundary.

**Tools.** `repo_map`, `search`, `grep`, `list_files`, `read_file` (with line numbers),
`edit`, `write_file`, `run`, `finish`.
- `edit` replaces an exact block of text. If the model quoted it imperfectly, it tries the same
  text ignoring every whitespace difference (a function quoted on one line still matches), then
  the most similar block of lines (90%+ similarity). Line numbers copied from `read_file` are
  dropped. In Python, a replacement with the wrong indentation is re-indented to fit, keeping
  the first version that parses.
- A file that doesn't exist gets "there is no file X; did you mean Y?" instead of an OS error.
- Any edit that would leave a Python file unparseable, or add a parse error to a C/C++ file, is
  rejected with the error's line, so the model fixes its edit instead of breaking the file.

**Loop.** Each reply must be one JSON object: `{"thought", "tool", "args"}`. Plain JSON works with
any OpenAI-compatible server, including small local models on ServeLLM. A reply that isn't valid
JSON gets an error message back; three in a row ends the run. Raw newlines inside JSON strings
are accepted, since models write code that way.

**Guards for small models**, added after reading the first real run's trajectories:
- the same action with the same result gets a warning from the second time, and the fifth time
  ends the attempt (one model sent the same refused edit 27 times);
- finishing straight after an edit, without running anything, is refused once;
- when a test run passes after an edit, the model is reminded that it can finish;
- `pytest` finding no tests (exit code 5) comes with a hint on how to check the fix instead;
- an edit whose new text is already in the file is refused, so it can't stack copies of code;
- line breaks typed as `\n` are converted when the edit fails otherwise;
- when the old text is a function's first line and the new text is a whole function (its body ends
  in `return` in Python, or it closes the function's brace in C/C++), the whole function is
  replaced instead of leaving the old body below the new one.

**Context compaction.** Old tool outputs make up most of the prompt and are rarely needed again.
Past a size budget, all but the last few are replaced by a one-line stub.

**Trajectories.** Every step (thought, tool, arguments, start of the output, time) is appended
to a JSONL file, for debugging and for analysing failures across a benchmark run.

**Best-of-n.** Several independent attempts (the first at temperature 0, the others sampled).
The pick is an attempt that passes the tests, with the smallest diff winning ties.

## 4. The vulnerability scanner (`scan/`)

Static **taint analysis**: values from untrusted sources are tracked to dangerous sinks.
- **Sources:** `request.args/form/json/...`, route parameters (Flask `<name>` but not
  `<int:name>`; FastAPI parameters unless annotated `int`/`float`/`bool`), `sys.argv`, `input()`.
- **Sinks:** SQL `execute`, `os.system`/`popen`, `subprocess` with `shell=True`, `eval`/`exec`,
  `pickle`, unsafe `yaml.load`, `open`, `requests`/`urlopen`, `render_template_string`, `redirect`.
- **Sanitizers:** `int()`, `shlex.quote`, `secure_filename`, `escape`, and others.

The analysis walks each function's statements in order:
- `if`/`try`/loop branches are analysed separately and merged;
- taint flows through assignments, f-strings, `%` and `.format`, containers, and method calls;
- imports are resolved, so `from subprocess import call as c` still counts as a sink.

**Across functions and files.** Each function gets a *summary*: which parameters reach its
return value, and which reach a sink. Summaries are recomputed until nothing changes (a
fixpoint), so a route handler passing `request.form["x"]` to a helper in another file that
builds SQL is caught. Each finding carries the full path, from source to sink, file:line by
file:line.

**Output.** Text, or SARIF 2.1.0, the format GitHub code scanning and IDEs read.

**LLM steps.** `triage` gives the model the data-flow path plus the function and asks for a
verdict. Static analysis can't see things like an allow-list check, so this removes false
alarms. `suggest_fix` asks for a minimal patch, applies it to a copy, checks the syntax and
**re-scans**: a fix counts as *verified* only if the finding is gone.

**Known limits** (both visible in the held-out benchmark):
- state stored on `self` in one method and used in another isn't tracked;
- `if url not in ALLOWED: abort()` isn't understood as validation (triage's job).

## 5. Benchmarks (`bench/`, `scan_bench.py`)

**Agent tasks** are scored the way SWE-bench scores:
1. the agent sees the repo and the issue;
2. hidden tests are added only after it finishes;
3. the task is *resolved* if they pass.

`bench --check` verifies each task itself: the hidden tests must fail on the buggy code and pass
with the reference fix.

`mine.py` turns a repo's git history into more tasks. A commit becomes a task when:
- it looks like a bug fix;
- it touches 1-3 source files;
- it changes tests;
- its tests fail at the parent commit and pass at the commit (SWE-bench's FAIL_TO_PASS rule).

`swebench.py` writes predictions in the official format, for the official Docker harness.

**Scanner comparison.** `scan_bench.py` runs RepoPilot, Bandit and Semgrep (when installed) on
code with `# expect: CWE-xx` labels and reports precision, recall and F1. A finding counts if it
points at a labeled line, because each tool numbers CWEs differently. The held-out corpus in
`benchmarks/scan_corpus` was written separately from `tests/scan_cases` (which the scanner was
built against), so its numbers aren't tuned.

## 6. C and C++

**Parsing.** tree-sitter parses C and C++ without compiling, so it works on any checkout. It never
runs the preprocessor, which causes most of its errors on real code, so annotation and export
macros (`GUARDED_BY(mu)`, `LEVELDB_EXPORT`, `LUAI_FUNC`) are blanked in place first, keeping every
line and column where it was. A `.h` file is parsed as both C and C++ and the grammar with fewer
errors wins. On LevelDB this leaves 42 lines with parse errors out of 28,971.

**Search and the repo map.** Definitions are functions, methods (`Class::method`), classes,
structs, enums, typedefs and macros. Most C++ projects document a function on its declaration in
the header, so that comment is carried over to the definition in the `.cc` file. Links in the
repo map go only from a file to the headers it includes and those headers' implementation files,
so a common name like `Get` doesn't tie unrelated files together.

**The scanner** follows the same summary-and-fixpoint design as the Python one, with C's own
problems:
- Sources: `argv` (with `argc`), `getenv`, `fgets`/`recv`/`fread`/`scanf` into a buffer,
  `std::cin`. Values carry labels, so a number read from input (`atoi`) is safe in a command but
  not as an allocation size.
- Data also moves through out-parameters (`void read(char *buf)`), pointer arithmetic,
  references, struct fields, class members (constructor to destructor), globals and virtual calls
  (resolved by the object's class).
- Constant conditions are folded (`if (0)`, `const int OFF = 0`, a function that returns a
  constant), and code after `return` or `exit()` is dead, so safe code isn't flagged for a path
  that can't run.
- **Memory.** Each pointer is allocated (by `malloc`, `new` or `new[]`) or freed. Using a freed
  pointer is CWE-416, freeing it again is CWE-415, and releasing with the wrong function (`delete`
  on `malloc` memory) is CWE-762. A helper that frees its argument is reported at the call.

**The agent** gets C/C++-aware edit checks: tree-sitter can't fully parse every real file, so an
edit is refused only if it adds parse errors. The sandbox allows compilers and build tools
(`g++`, `clang++`, `cl`, `make`, `cmake`, `ctest`) and programs built inside the workspace.

**Benchmarks.** Each built-in C++ task ships a small `run_tests.py` that finds a compiler (`$CXX`,
g++, clang++ or MSVC), builds every `tests/test_*.cpp` with the sources and runs it, so the same
task works on Linux and Windows. The miner recognizes C/C++ test files (`*_test.cc`, `tests/`),
takes the project's test command (`make test`, or `configure && build && test` steps), and moves
build-file changes (a test added to `CMakeLists.txt`) along with the hidden tests.
`benchmarks/juliet.py` scores the scanner on NIST's Juliet suite function by function: a finding
in a `bad` function is a detection, one in a `good` function is a false alarm.

## 7. JavaScript and TypeScript

**Parsing.** tree-sitter again, with the JavaScript grammar for `.js .mjs .cjs .jsx` and the
TypeScript one for `.ts .mts .cts`. A `.tsx` file, or a `.ts` file that fails to parse, is tried
with the TSX grammar. Minified and bundled files (`.min.js`, `.bundle.js`) are skipped. On axios,
Vue core, Express and NestJS, 147 of 547,185 lines have parse errors (143 of them in NestJS).

**Search and the repo map.** JavaScript has many ways to define a function, and all of these
become definitions:
- `function f`, `const f = () =>`, class methods and arrow-function fields (`Router.handle`);
- `exports.f`, `module.exports = { ... }` and `Foo.prototype.m` (as `Foo.m`);
- methods of object literals (`api.load`);
- in TypeScript, interfaces, type aliases, enums and overload signatures.

A JSDoc comment is the definition's docstring, even with a blank line before the code; its
`@param` tags are dropped. In the repo map, a file links to every module it imports: `import {
get as fetchJSON } from './http'` renames things, so matching names alone would miss it. Imports
are resolved the way bundlers do: `./x.js` may be `x.ts`, and a folder means its `index` file.
Files with no imports (old browser scripts) fall back to linking by name.

**The scanner** follows the same summary-and-fixpoint design, adapted to how JS code is
written:
- **Sources.** Request objects in route handlers (`req.query`, `req.body`, Koa's `ctx`), whether
  the route is on `app`, a `Router` or plain `http.createServer`. NestJS's `@Query()`-style
  decorators aren't modeled. Also `process.argv`, the browser's `location`, `document.cookie` and
  `postMessage` data, socket messages, and Electron `ipcMain` handlers (the renderer is
  untrusted). Fields multer sets itself (`req.file.path`) aren't sources.
- **Names.** Imports and `require` are resolved, including destructuring, renames and
  `util.promisify`, so `const { exec: run } = require('node:child_process')` makes `run(cmd)` a
  `child_process.exec` call.
- **Sinks.** Each sink lists the argument that matters and when it's dangerous:
  - `spawn` only when the program itself, or a shell, comes from the user;
  - SSRF only when the start of the URL does, not a path on a fixed host;
  - `res.send` only for HTML, not `res.json` or text responses;
  - database calls only for SQL built by concatenation or a template string, not placeholders;
  - Mongo queries only for a user-built `$where`.
  Other sinks: `eval` and `vm`, `fs`, redirects, DOM `innerHTML` and React's
  `dangerouslySetInnerHTML`, `libxmljs` with entity expansion, `node-serialize`, and regexes with
  nested quantifiers.
- **Cleaning** is per weakness. `path.basename` cleans file paths but not SQL; `encodeURIComponent`
  cleans URLs and HTML, not shell commands. Checks in `if` statements count too: an allow-list
  `includes`, an anchored regex `test`, a `startsWith('https://')` scheme check, or a project's own
  `isValid...` helper, when the failing branch returns or throws.
- **Data flow** goes through callbacks (`.then`, `.map`, event handlers), closures defined in the
  same function, module-level variables and functions in other files. String methods like `slice`
  keep only their receiver's taint, so user-chosen indexes into server data aren't flagged.
- **Electron.** A `BrowserWindow` with `nodeIntegration: true`, `contextIsolation: false` or
  `webSecurity: false` is CWE-693.
- **Test code** (`test/`, `__tests__/`, `*.spec.ts` ...) is skipped unless `--include-tests` is
  passed: test servers echo requests on purpose, and on Express and axios they were nearly all of
  the noise.

**Keeping it fast.** On a 2,600-line Vue file the first version ran out of memory, so the
analysis now:
- evaluates a call's receiver once, because `a.b().c().d()` re-evaluated per link was 3^n;
- runs a loop body twice only at the outer level, because nested loops ran 2^depth times;
- caps the length of the paths it records and deduplicates summary sinks, because recursive
  helpers made them grow without end.

All of Vue core (322 files) now takes 5 s.

**The agent and triage.** Edits to JS/TS files are refused only if they add parse errors, and a
whole function can be replaced by name (`Class.method`). The sandbox allows `node`, `npm`, `npx`,
`yarn`, `pnpm`, `tsc`, `jest`, `vitest` and `mocha`. Triage shows the model the enclosing
function in a `js`/`ts` code block, with advice for each weakness. A proposed fix is accepted only
if re-scanning a copy of the repo (without `node_modules`) no longer finds the problem.
