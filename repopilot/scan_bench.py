"""Score the scanner against labeled code, side by side with Bandit, Flawfinder and Semgrep (if installed).

Labels are `# expect: CWE-xx` (Python) or `// expect: CWE-xx` (C/C++) comments on vulnerable lines.
Bandit only reads Python and Flawfinder only C/C++, so each runs where it applies. Tools use different CWE numbers for
the same bug (Bandit files yaml.load under CWE-20, for example), so a finding counts as correct
if it points at a labeled line (same file, within one line); CWE agreement is reported separately
for RepoPilot. Duplicate findings on one line count once.
"""
import csv
import io
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .repo.files import CODE, language
from .scan.taint import scan

LABEL = re.compile(r"(?:#|//|/\*)\s*expect:\s*(CWE-\d+(?:\s*,\s*CWE-\d+)*)")


def _code_files(folder):
    return [f for f in sorted(Path(folder).rglob("*")) if f.is_file() and language(f) in CODE]


def has_language(folder, langs):
    return any(language(f) in langs for f in _code_files(folder))


def labels(folder):
    out = set()
    for f in _code_files(folder):
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = LABEL.search(line)
            if m:
                for cwe in re.findall(r"CWE-\d+", m.group(1)):
                    out.add((f.relative_to(folder).as_posix(), i, cwe))
    return out


def score(found, expected, slack=1):
    """found: set of (file, line). expected: set of (file, line, cwe)."""
    exp_locs = {(f, l) for f, l, _ in expected}
    hit = lambda f, l: any(f == ef and abs(l - el) <= slack for ef, el in exp_locs)
    tp = {x for x in found if hit(*x)}
    matched = {(ef, el) for ef, el in exp_locs if any(f == ef and abs(l - el) <= slack for f, l in found)}
    p = len(tp) / len(found) if found else 0.0
    r = len(matched) / len(exp_locs) if exp_locs else 0.0
    return {"findings": len(found), "tp": len(tp), "fp": len(found) - len(tp), "fn": len(exp_locs) - len(matched),
            "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "false_positives": sorted(found - tp), "missed": sorted(exp_locs - matched)}


def run_repopilot(folder):
    findings = scan(folder)
    return {(f.file, f.line) for f in findings}, {(f.file, f.line, f.cwe) for f in findings}


def _find(name):
    """On PATH, or installed next to this Python (a venv that isn't activated)."""
    here = Path(sys.executable).parent / (name + (".exe" if sys.platform == "win32" else ""))
    return shutil.which(name) or (str(here) if here.exists() else None)


def run_bandit(folder, min_severity="LOW"):
    exe = _find("bandit")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "-r", "-q", "-f", "json", str(folder)], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return None
    order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    out = set()
    for r in json.loads(p.stdout or "{}").get("results", []):
        if order[r["issue_severity"]] >= order[min_severity]:
            out.add((Path(r["filename"]).resolve().relative_to(Path(folder).resolve()).as_posix(), r["line_number"]))
    return out


def run_flawfinder(folder, min_level=1):
    """Flawfinder matches risky C/C++ function names (strcpy, system, printf, ...) and rates them 0-5."""
    exe = _find("flawfinder")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "--csv", "--quiet", "--dataonly", f"--minlevel={min_level}", str(folder)],
                           capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return None
    base = Path(folder).resolve()
    return {(Path(r["File"]).resolve().relative_to(base).as_posix(), int(r["Line"]))
            for r in csv.DictReader(io.StringIO(p.stdout))}


def run_semgrep(folder, config="p/python", timeout=120):
    """Registry configs like p/python need internet; pass a local rules file/folder to run offline."""
    exe = _find("semgrep")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "scan", "--config", config, "--json", "--quiet", "--metrics", "off", str(folder)],
                           capture_output=True, text=True, timeout=timeout)
        data = json.loads(p.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return None
    if data.get("errors") and not data.get("results"):
        return None                                   # e.g. no network to fetch the rule pack
    base = Path(folder).resolve()
    return {(Path(r["path"]).resolve().relative_to(base).as_posix(), r["start"]["line"]) for r in data.get("results", [])}


def compare(folder, semgrep_config="p/python", tools=("bandit", "flawfinder", "semgrep")):
    expected = labels(folder)
    rows = {}
    t = time.time()
    locs, with_cwe = run_repopilot(folder)
    rows["RepoPilot (taint analysis)"] = {**score(locs, expected), "seconds": time.time() - t,
                                         "cwe_agreement": len(with_cwe & expected) / max(len(locs & {(f, l) for f, l, _ in expected}), 1)}
    python, c = has_language(folder, {"python"}), has_language(folder, {"c", "cpp"})
    for tool, name, fn, applies in [
            ("bandit", "Bandit (all findings)", lambda: run_bandit(folder), python),
            ("bandit", "Bandit (medium+ severity)", lambda: run_bandit(folder, "MEDIUM"), python),
            ("flawfinder", "Flawfinder (all findings)", lambda: run_flawfinder(folder), c),
            ("flawfinder", "Flawfinder (level 3+)", lambda: run_flawfinder(folder, 3), c),
            ("semgrep", f"Semgrep ({semgrep_config})", lambda: run_semgrep(folder, semgrep_config), True)]:
        if tool not in tools or not applies:
            continue
        t = time.time()
        found = fn()
        if found is not None:
            rows[name] = {**score(found, expected), "seconds": time.time() - t}
    return expected, rows


def table(rows):
    lines = ["| Tool | Findings | Correct | False alarms | Missed | Precision | Recall | F1 | Time |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for name, r in rows.items():
        lines.append(f"| {name} | {r['findings']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['precision']:.2f} | "
                     f"{r['recall']:.2f} | {r['f1']:.2f} | {r['seconds']:.2f}s |")
    return "\n".join(lines)
