"""Score the C/C++ scanner on NIST's Juliet test suite (SARD), side by side with Flawfinder.

    python benchmarks/juliet.py <juliet-root> [--cwe CWE78 CWE134 ...] [--split test] [--limit N]

Juliet (https://samate.nist.gov/SARD) has thousands of small programs, each with a flawed function
(named ...bad...) and fixed versions (named ...good...), in many "flow variants": the same bug
behind constant conditions, loops, helper functions, files, function pointers, classes and
containers. A test case is one program (one to five files). Per case:

  detected     a finding of the case's CWE inside a bad function
  false alarm  a finding of the case's CWE inside a good function

Cases are split by a hash of their name: 30% "dev" (used while building the scanner), 70% "test"
(reported once). Get the suite from a mirror such as https://github.com/arichardson/juliet-test-suite-c.
"""
import argparse
import csv
import hashlib
import io
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from repopilot.repo import cfamily  # noqa: E402
from repopilot.scan.ctaint import CScanner  # noqa: E402

# which reported CWEs count for a Juliet CWE (path traversal: RepoPilot reports the parent, CWE-22)
MATCH = {"CWE78": {"CWE-78"}, "CWE134": {"CWE-134"}, "CWE23": {"CWE-22", "CWE-23"}, "CWE36": {"CWE-22", "CWE-36"},
         "CWE415": {"CWE-415"}, "CWE416": {"CWE-416"}, "CWE762": {"CWE-762"}, "CWE242": {"CWE-242"},
         "CWE789": {"CWE-789"}, "CWE121": {"CWE-120", "CWE-121"}, "CWE122": {"CWE-120", "CWE-122"}}
DEFAULT = ["CWE78", "CWE134", "CWE23", "CWE36", "CWE415", "CWE416", "CWE762", "CWE242"]
CASE = re.compile(r"^(CWE\d+_.+?_\d+)(?:[a-e]|_bad|_good\w*)?\.(?:c|cpp|h)$")


def split_of(case: str) -> str:
    return "dev" if int(hashlib.sha1(case.encode()).hexdigest()[:8], 16) % 10 < 3 else "test"


def cases(root, cwe):
    folders = [d for d in (Path(root) / "testcases").iterdir() if d.is_dir() and d.name.split("_")[0] == cwe]
    groups = defaultdict(list)
    for folder in folders:
        for f in sorted(folder.rglob("*")):
            m = CASE.match(f.name)
            if m and f.is_file():
                groups[m.group(1)].append(f)
    return dict(sorted(groups.items()))


def kind(function: str) -> str:
    low = (function or "").lower()
    return "bad" if "bad" in low else "good" if "good" in low else "other"


def function_at(parsed, line):
    """Name of the function definition that contains line."""
    best, stack = None, [parsed.root]
    while stack:
        n = stack.pop()
        if not n.start_point[0] + 1 <= line <= n.end_point[0] + 1:
            continue
        if n.type == "function_definition":
            fd = cfamily._function_declarator(n.child_by_field_name("declarator"))
            if fd is not None and fd.child_by_field_name("declarator") is not None:
                best = parsed.text(fd.child_by_field_name("declarator"))
        stack.extend(n.named_children)
    return best


def score_case(findings, match):
    """(detected, false alarm, false alarm of another CWE): the last one is a finding of any other
    type inside good code, which the case's own CWE columns would not show."""
    hit = {kind(f.function) for f in findings if f.cwe in match}
    return "bad" in hit, "good" in hit, any(kind(f.function) == "good" for f in findings if f.cwe not in match)


def run_repopilot(groups, support, match):
    out = {}
    for case, files in groups.items():
        parsed = [(f.name, cfamily.parse(f.name, f.read_text(encoding="utf-8", errors="replace"))) for f in files]
        out[case] = score_case(CScanner(parsed + support).run(), match)
    return out


def run_flawfinder(groups, match):
    """Flawfinder on every file at once; each hit is placed in the function around its line."""
    files = [f for fs in groups.values() for f in fs if f.suffix != ".h"]
    owner = {f: case for case, fs in groups.items() for f in fs}
    hits = defaultdict(list)
    for i in range(0, len(files), 400):
        p = subprocess.run(["flawfinder", "--csv", "--quiet", "--dataonly", *map(str, files[i:i + 400])],
                           capture_output=True, text=True)
        for r in csv.DictReader(io.StringIO(p.stdout)):
            hits[Path(r["File"])].append((int(r["Line"]), {c.strip() for c in r["CWEs"].split(",")}))
    out = {}
    parsed_cache = {}
    for case, fs in groups.items():
        found = []
        for f in fs:
            for line, cwes in hits.get(f, []):
                if f not in parsed_cache:
                    parsed_cache[f] = cfamily.parse(f.name, f.read_text(encoding="utf-8", errors="replace"))
                found.append((kind(function_at(parsed_cache[f], line)), cwes))
        hit = {k for k, cwes in found if cwes & match}
        out[case] = ("bad" in hit, "good" in hit, any(k == "good" for k, cwes in found if not cwes & match))
    return out


def summarize(results):
    n = len(results)
    tp = sum(1 for d, _, _ in results.values() if d)
    fp = sum(1 for _, g, _ in results.values() if g)
    other = sum(1 for _, _, o in results.values() if o)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / n if n else 0.0
    return {"cases": n, "detected": tp, "false_alarms": fp, "other": other, "recall": recall,
            "false_alarm_rate": fp / n if n else 0.0,
            "precision": precision, "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--cwe", nargs="+", default=DEFAULT)
    ap.add_argument("--split", choices=["dev", "test", "all"], default="test")
    ap.add_argument("--limit", type=int, default=0, help="at most N cases per CWE (0 = all)")
    ap.add_argument("--tools", default="flawfinder")
    ap.add_argument("--show-misses", type=int, default=0)
    a = ap.parse_args()
    root = Path(a.root)
    support_dir = root / "testcasesupport"
    support = [(f.name, cfamily.parse(f.name, f.read_text(encoding="utf-8", errors="replace")))
               for f in sorted(support_dir.glob("*")) if f.suffix in (".c", ".h")]
    lines = ["| CWE | Cases | Tool | Detected | False alarms | Recall | False-alarm rate | Precision | F1 | Good code flagged as another CWE |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    totals = defaultdict(dict)
    for cwe in a.cwe:
        groups = {c: fs for c, fs in cases(root, cwe).items() if a.split == "all" or split_of(c) == a.split}
        if a.limit:
            groups = dict(list(groups.items())[:a.limit])
        if not groups:
            continue
        match = MATCH[cwe]
        t = time.time()
        rp = run_repopilot(groups, support, match)
        took = time.time() - t
        rows = [("RepoPilot", rp)]
        if "flawfinder" in a.tools:
            rows.append(("Flawfinder", run_flawfinder(groups, match)))
        for name, res in rows:
            s = summarize(res)
            totals[name].update({f"{cwe}:{c}": v for c, v in res.items()})
            lines.append(f"| {cwe} | {s['cases']} | {name} | {s['detected']} | {s['false_alarms']} | {s['recall']:.2f} | "
                         f"{s['false_alarm_rate']:.2f} | {s['precision']:.2f} | {s['f1']:.2f} | {s['other']} |")
        print(f"{cwe}: {len(groups)} cases, RepoPilot {took:.1f}s", file=sys.stderr)
        if a.show_misses:
            missed = [c for c, (d, _, _) in rp.items() if not d][:a.show_misses]
            alarms = [c for c, (_, g, _) in rp.items() if g][:a.show_misses]
            print(f"  missed: {missed}\n  false alarms: {alarms}", file=sys.stderr)
    for name, res in totals.items():
        s = summarize(res)
        lines.append(f"| **all** | {s['cases']} | {name} | {s['detected']} | {s['false_alarms']} | {s['recall']:.2f} | "
                     f"{s['false_alarm_rate']:.2f} | {s['precision']:.2f} | {s['f1']:.2f} | {s['other']} |")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
