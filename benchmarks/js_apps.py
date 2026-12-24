"""The JavaScript scanner on two deliberately vulnerable Node.js apps, against their own documentation.

    python benchmarks/js_apps.py --dvna <clone of appsecco/dvna> --nodegoat <clone of OWASP/NodeGoat>
        [--tools eslint,njsscan]

DVNA (Damn Vulnerable NodeJS Application) and OWASP NodeGoat each document their vulnerabilities:
DVNA in docs/solution/*.md and NodeGoat in its tutorial (app/views/tutorial/*.html). The ground
truth below lists the ones that are in the JavaScript code. It leaves out what no code scanner
can see in a .js file: weak authentication and access control, missing logging, CSRF, outdated
dependencies, and XSS that lives in the HTML templates.

A finding counts if it is on a documented line (one line of slack). Findings elsewhere are
counted as "other findings": these apps have more problems than their docs list, so those are
not automatically false alarms, and RepoPilot's are reviewed by hand in benchmarks/results.md.
"""
import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from repopilot.scan.jstaint import scan_path  # noqa: E402
from repopilot.scan_bench import _ranges_to_lines, run_eslint, run_njsscan  # noqa: E402

# (file, line, CWE, what, where it is documented)
APPS = {
    "dvna": ("appsecco/dvna", "9ba473a", [
        ("core/appHandler.js", 11, "CWE-89", "SQL injection in user search", "docs/solution/a1-injection.md"),
        ("core/appHandler.js", 39, "CWE-78", "command injection in ping", "docs/solution/a1-injection.md"),
        ("core/appHandler.js", 188, "CWE-601", "open redirect", "docs/solution/ax-unvalidated-redirects-and-forwards.md"),
        ("core/appHandler.js", 218, "CWE-502", "node-serialize unserialize of an upload", "docs/solution/a8-insecure-deserialization.md"),
        ("core/appHandler.js", 235, "CWE-611", "XML external entities (libxmljs noent)", "docs/solution/a4-xxe.md"),
    ]),
    "nodegoat": ("OWASP/NodeGoat", "c5cb68a", [
        ("app/routes/contributions.js", 32, "CWE-95", "eval of preTax", "app/views/tutorial/a1.html"),
        ("app/routes/contributions.js", 33, "CWE-95", "eval of afterTax", "app/views/tutorial/a1.html"),
        ("app/routes/contributions.js", 34, "CWE-95", "eval of roth", "app/views/tutorial/a1.html"),
        ("app/data/allocations-dao.js", 78, "CWE-943", "NoSQL injection through $where", "app/views/tutorial/a1.html"),
        ("app/routes/session.js", 64, "CWE-117", "log injection of the user name", "app/views/tutorial/a1.html"),
        ("app/routes/research.js", 16, "CWE-918", "server-side request forgery", "app/views/tutorial/ssrf.html"),
        ("app/routes/index.js", 72, "CWE-601", "open redirect", "app/views/tutorial/a10.html"),
        ("app/routes/profile.js", 61, "CWE-1333", "ReDoS: /([0-9]+)+#/ run on user input", "app/views/tutorial/redos.html"),
    ]),
}


def commit_of(folder):
    try:
        return subprocess.run(["git", "-C", str(folder), "rev-parse", "--short", "HEAD"], capture_output=True,
                              text=True).stdout.strip()
    except OSError:
        return "?"


def evaluate(found, truth, slack=1):
    """(documented lines found, other findings, found with the right CWE)."""
    on = lambda f, l, tf, tl: f == tf and abs(l - tl) <= slack
    hit = {(tf, tl) for tf, tl, *_ in truth if any(on(f, l, tf, tl) for f, l, *_ in found)}
    others = [x for x in found if not any(on(x[0], x[1], tf, tl) for tf, tl, *_ in truth)]
    return hit, others


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dvna")
    p.add_argument("--nodegoat")
    p.add_argument("--tools", default="eslint,njsscan")
    a = p.parse_args()
    tools = [t for t in a.tools.split(",") if t]
    totals = {}
    for app, folder in (("dvna", a.dvna), ("nodegoat", a.nodegoat)):
        if not folder:
            continue
        repo, pinned, truth = APPS[app]
        print(f"\n## {repo} (ground truth for commit {pinned}; this clone: {commit_of(folder)})\n")
        print("| Tool | Documented found | Right CWE | Other findings |")
        print("| --- | --- | --- | --- |")
        exp = {(f, l, c) for f, l, c, *_ in truth}
        runs = {"RepoPilot": [(f.file, f.line, f.cwe) for f in scan_path(folder)]}
        if "njsscan" in tools and (r := run_njsscan(folder)) is not None:
            runs["njsscan"] = [(f, l, None) for f, l in _ranges_to_lines(r, exp)]
        if "eslint" in tools and (r := run_eslint(folder)) is not None:
            runs["ESLint security plugin"] = [(f, l, None) for f, l in _ranges_to_lines(r, exp)]
        notes = []
        for tool, found in runs.items():
            hit, others = evaluate(found, truth)
            right = sum(1 for f, l, c, *_ in truth if any(ff == f and abs(ll - l) <= 1 and cc == c for ff, ll, cc in found))
            cwe = f"{right}" if tool == "RepoPilot" else "-"
            print(f"| {tool} | {len(hit)}/{len(truth)} | {cwe} | {len(others)} |")
            t = totals.setdefault(tool, [0, 0, 0])
            t[0] += len(hit)
            t[1] += len(truth)
            t[2] += len(others)
            if tool == "RepoPilot":
                notes += [f"- RepoPilot missed {f}:{l} {c} ({what})" for f, l, c, what, _ in truth if (f, l) not in hit]
                notes += [f"- RepoPilot's other finding: {f}:{l} {c}" for f, l, c in others]
        if notes:
            print("\n" + "\n".join(notes))
    if len(totals) and a.dvna and a.nodegoat:
        print("\n## Both apps\n\n| Tool | Documented found | Other findings |\n| --- | --- | --- |")
        for tool, (hit, n, others) in totals.items():
            print(f"| {tool} | {hit}/{n} | {others} |")


if __name__ == "__main__":
    main()
