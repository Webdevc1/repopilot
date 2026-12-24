"""Command line: python -m repopilot <command> ...   (python -m repopilot -h for the list)"""
import argparse
import json
import sys
from pathlib import Path


def _llm(cache=True):
    from .config import LLMSettings
    from .llm import LLM
    return LLM(LLMSettings.from_env(), cache=cache)


def _index(path, llm=None):
    from .search.index import RepoIndex
    try:
        return RepoIndex.load(path, llm=llm)
    except (FileNotFoundError, KeyError, ValueError):
        idx = RepoIndex.build(path, llm=llm)
        idx.save()
        return idx


def _ask_config(path, **overrides):
    from .ask.rag import AskConfig
    f = Path(path) / ".repopilot" / "search_config.json"
    cfg = AskConfig.from_dict(json.loads(f.read_text())) if f.exists() else AskConfig()
    for k, v in overrides.items():
        if v is not None:
            setattr(cfg, k, v)
    return cfg


def cmd_index(a):
    from .search.index import RepoIndex
    idx = RepoIndex.build(a.path, llm=_llm() if a.api_embeddings else None)
    idx.save()
    print(f"indexed {len(idx.chunks)} chunks from {len({c.path for c in idx.chunks})} files -> {Path(a.path) / '.repopilot'}")


def cmd_search(a):
    from .ask.rag import retrieve
    for c in retrieve(_index(a.path), a.query, _ask_config(a.path, top_k=a.k)):
        print(c.header())


def cmd_ask(a):
    from .ask.rag import answer
    llm = _llm()
    print(answer(_index(a.path, llm), a.question, llm, _ask_config(a.path, top_k=a.k, rewrite=a.rewrite)).render())


def cmd_evalset(a):
    from .ask import evalset
    idx = _index(a.path)
    items = evalset.from_llm(idx, _llm(), n=a.n) if a.llm else evalset.from_docstrings(idx)
    evalset.save(items, a.out)
    print(f"{len(items)} questions -> {a.out}")


def cmd_eval(a):
    from .ask.evalset import load, split_of
    from .ask.metrics import evaluate
    items = [i for i in load(a.evalset) if a.split == "all" or split_of(i["id"]) == a.split]
    m = evaluate(_index(a.path), items, _ask_config(a.path, top_k=a.k), _llm() if a.rewrite_llm else None)
    print(json.dumps({k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items() if k != "per_item"}, indent=1))


def cmd_improve(a):
    from .ask.evalset import load, split_of
    from .ask.improve import improve, report
    from .ask.metrics import evaluate
    from .ask.rag import AskConfig
    idx, items = _index(a.path), load(a.evalset)
    llm = _llm() if a.with_llm else None
    start = AskConfig(top_k=a.k)
    final, history = improve(idx, items, start, llm=llm, rounds=a.rounds, metric=a.metric,
                             log_path=Path(a.path) / ".repopilot" / "improve_runs.jsonl")
    test = [i for i in items if split_of(i["id"]) == "test"]
    before, after = evaluate(idx, test, start, llm)[a.metric], evaluate(idx, test, final, llm)[a.metric]
    (Path(a.path) / ".repopilot" / "search_config.json").write_text(json.dumps(final.to_dict(), indent=1))
    print(report(history, before, after, a.metric))
    print(f"\nsaved the improved settings to {Path(a.path) / '.repopilot' / 'search_config.json'} (search/ask use them)")


def cmd_fix(a):
    from .agent.loop import AgentConfig
    from .pipeline import run_pipeline
    r = run_pipeline(a.path, a.issue, _llm(), a.test_cmd, n=a.n, cfg=AgentConfig(max_steps=a.max_steps),
                     apply=a.apply, branch=a.branch, open_pr=a.pr, docker=None)
    print(Path(r["pr_markdown"]).read_text(encoding="utf-8"))
    print(json.dumps({k: r[k] for k in ("ok", "passed", "branch", "pr_url", "patch")}, indent=1))


def cmd_scan(a):
    from .scan.sarif import to_sarif
    from .scan.taint import scan
    from .scan.triage import suggest_fix, triage
    findings = scan(a.path, include_tests=a.include_tests)
    root = a.path if Path(a.path).is_dir() else str(Path(a.path).parent)
    llm = _llm() if (a.triage or a.fix) else None
    for f in findings:
        print(f"{f.file}:{f.line}  {f.cwe} {f.title}  in {f.function}() -> {f.sink}")
        for s in f.path:
            print(f"      {s.file}:{s.line}  {s.note}")
        if a.triage:
            t = triage(f, llm, root)
            print(f"   triage: {t['verdict']} ({t['confidence']:.2f}) {t['reason']}")
        if a.fix:
            fx = suggest_fix(f, llm, root)
            print(f"   fix ({'verified' if fx['verified'] else 'NOT verified'}): {fx.get('explanation') or fx.get('error')}")
    print(f"\n{len(findings)} finding(s)")
    if a.sarif:
        Path(a.sarif).write_text(json.dumps(to_sarif(findings), indent=1))
        print(f"SARIF -> {a.sarif}")
    return 1 if findings and a.fail_on_findings else 0


def cmd_scan_bench(a):
    from .scan_bench import compare, table
    expected, rows = compare(a.corpus, a.semgrep_config, tools=tuple(t for t in a.tools.split(",") if t))
    print(f"{a.corpus}: {len(expected)} labeled vulnerabilities\n")
    print(table(rows))


def cmd_bench(a):
    from .agent.loop import AgentConfig
    from .bench.run import run_bench, self_check
    from .bench.swebench import write_predictions
    from .bench.cpp_tasks import CPP_TASKS
    from .bench.tasks import BUILTIN, load_tasks
    suites = {"python": BUILTIN, "cpp": CPP_TASKS, "all": BUILTIN + CPP_TASKS}
    tasks = load_tasks(a.tasks) if a.tasks else suites[a.suite]
    if a.only:
        tasks = [t for t in tasks if t.id in a.only.split(",")]
    if a.check:
        bad = 0
        for tid, before, after, out in self_check(tasks):
            ok = not before and after
            bad += not ok
            print(f"{'ok ' if ok else 'BAD'} {tid}  fails-before={not before} passes-with-fix={after}")
            if not ok:
                print("    " + out.strip().replace("\n", "\n    ")[-1500:])
        return 1 if bad else 0
    rows = run_bench(tasks, _llm(cache=not a.no_cache), AgentConfig(max_steps=a.max_steps), n=a.n, out_dir=a.out)
    print("\n" + (Path(a.out) / "summary.md").read_text())
    if a.predictions:
        write_predictions(rows, a.predictions)


def cmd_mine(a):
    from .bench.mine import mine
    made = mine(a.repo, a.out, max_tasks=a.max, validate=not a.no_validate, test_cmd=a.test_cmd, log=print)
    print(f"{len(made)} task(s) -> {a.out}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="repopilot", description="Self-hosted AI software engineer.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("index", help="index a repository for search"); s.add_argument("path")
    s.add_argument("--api-embeddings", action="store_true", help="use REPOPILOT_EMBED_MODEL instead of the built-in embedder")
    s.set_defaults(fn=cmd_index)
    s = sub.add_parser("search", help="find code (no LLM needed)"); s.add_argument("path"); s.add_argument("query")
    s.add_argument("-k", type=int, default=None); s.set_defaults(fn=cmd_search)
    s = sub.add_parser("ask", help="ask a question; the answer cites code"); s.add_argument("path"); s.add_argument("question")
    s.add_argument("-k", type=int, default=None); s.add_argument("--rewrite", choices=["none", "multi", "hyde"], default=None)
    s.set_defaults(fn=cmd_ask)
    s = sub.add_parser("evalset", help="build a question set for evaluating search"); s.add_argument("path")
    s.add_argument("--llm", action="store_true", help="LLM-written questions (realistic) instead of docstrings")
    s.add_argument("-n", type=int, default=150); s.add_argument("--out", default="evalset.jsonl"); s.set_defaults(fn=cmd_evalset)
    s = sub.add_parser("eval", help="measure search quality"); s.add_argument("path"); s.add_argument("--evalset", required=True)
    s.add_argument("--split", default="test", choices=["train", "dev", "test", "all"]); s.add_argument("-k", type=int, default=None)
    s.add_argument("--rewrite-llm", action="store_true"); s.set_defaults(fn=cmd_eval)
    s = sub.add_parser("improve", help="self-improvement loop for search"); s.add_argument("path")
    s.add_argument("--evalset", required=True); s.add_argument("--rounds", type=int, default=4); s.add_argument("-k", type=int, default=8)
    s.add_argument("--metric", default="mrr", choices=["mrr", "recall@k", "ndcg@k", "hit@1"])
    s.add_argument("--with-llm", action="store_true", help="also try LLM query rewriting"); s.set_defaults(fn=cmd_improve)
    s = sub.add_parser("fix", help="issue -> tested, security-checked patch (and optionally a PR)")
    s.add_argument("path"); s.add_argument("issue"); s.add_argument("--test-cmd", default=None); s.add_argument("-n", type=int, default=1)
    s.add_argument("--max-steps", type=int, default=30); s.add_argument("--apply", action="store_true", help="commit on a new branch")
    s.add_argument("--branch"); s.add_argument("--pr", action="store_true", help="push and open a PR with gh (needs --apply)")
    s.set_defaults(fn=cmd_fix)
    s = sub.add_parser("scan", help="find security vulnerabilities"); s.add_argument("path"); s.add_argument("--sarif")
    s.add_argument("--triage", action="store_true"); s.add_argument("--fix", action="store_true")
    s.add_argument("--fail-on-findings", action="store_true", help="exit 1 if anything is found (for CI)")
    s.add_argument("--include-tests", action="store_true", help="also scan JavaScript/TypeScript test files")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("scan-bench", help="precision/recall vs Bandit, Flawfinder, ESLint, njsscan and Semgrep")
    s.add_argument("--corpus", default="benchmarks/scan_corpus"); s.add_argument("--semgrep-config", default="p/python")
    s.add_argument("--tools", default="bandit,flawfinder,semgrep,eslint,njsscan", help="other tools to compare against (comma-separated, or '')")
    s.set_defaults(fn=cmd_scan_bench)
    s = sub.add_parser("bench", help="run the agent on benchmark tasks"); s.add_argument("--tasks", help="folder of tasks (default: built-in)")
    s.add_argument("--suite", choices=["python", "cpp", "all"], default="python",
                   help="built-in tasks to run: the 8 Python ones, the 8 C++ ones (need g++, clang++ or MSVC), or all 16")
    s.add_argument("--only", help="comma-separated task ids"); s.add_argument("-n", type=int, default=1)
    s.add_argument("--max-steps", type=int, default=30); s.add_argument("--out", default="benchmarks/agent_run")
    s.add_argument("--predictions", help="also write SWE-bench predictions JSONL here")
    s.add_argument("--no-cache", action="store_true",
                   help="ask the model every time instead of reusing saved replies to identical requests")
    s.add_argument("--check", action="store_true", help="only verify the tasks themselves (no LLM)"); s.set_defaults(fn=cmd_bench)
    s = sub.add_parser("mine", help="mine benchmark tasks from git history"); s.add_argument("repo"); s.add_argument("--out", default="mined_tasks")
    s.add_argument("--max", type=int, default=20); s.add_argument("--no-validate", action="store_true")
    s.add_argument("--test-cmd", help="how to run the tests (default: pytest on the commit's test files for Python; "
                   "for C/C++ it is required, e.g. 'make test' or 'python run_tests.py')")
    s.set_defaults(fn=cmd_mine)

    a = p.parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
