import json
import re
import shutil
from pathlib import Path

from repopilot.llm import FakeLLM
from repopilot.scan.sarif import to_sarif
from repopilot.scan.taint import scan
from repopilot.scan.triage import suggest_fix, triage

CASES = Path(__file__).parent / "scan_cases"


def expected():
    out = set()
    for f in CASES.glob("*.py"):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            m = re.search(r"# expect: (CWE-\d+)", line)
            if m:
                out.add((f.name, i, m.group(1)))
    return out


def test_finds_every_labeled_vulnerability_and_nothing_else():
    found = {(f.file, f.line, f.cwe) for f in scan(CASES)}
    missed = expected() - found
    false_alarms = found - expected()
    assert not missed, f"missed: {sorted(missed)}"
    assert not false_alarms, f"false positives: {sorted(false_alarms)}"


def test_paths_explain_the_flow():
    f = next(f for f in scan(CASES) if f.file == "cross_utils.py")
    notes = " | ".join(s.note for s in f.path)
    assert "untrusted input: request.form" in notes and "passed to archive()" in notes and "reaches subprocess.call" in notes
    assert f.path[0].file == "cross_app.py" and f.path[-1].file == "cross_utils.py"


def test_sarif_is_well_formed():
    s = to_sarif(scan(CASES))
    run = s["runs"][0]
    assert s["version"] == "2.1.0" and run["results"]
    ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in ids for r in run["results"])
    json.dumps(s)


def test_triage_reads_the_llm_verdict():
    f = next(f for f in scan(CASES) if f.file == "code_eval.py")
    llm = FakeLLM(['{"verdict": "true_positive", "confidence": 0.9, "reason": "eval on raw input"}'])
    assert triage(f, llm, CASES)["verdict"] == "true_positive"
    assert "eval(expression)" in llm.calls[0][0]["content"]          # the model saw the code


def test_fix_is_verified_by_rescanning(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    shutil.copy(CASES / "code_eval.py", root / "code_eval.py")
    f = next(f for f in scan(root) if f.cwe == "CWE-95")
    good = FakeLLM([json.dumps({"old": "    return str(eval(expression))  # expect: CWE-95",
                                "new": "    import ast\n    return str(ast.literal_eval(expression))",
                                "explanation": "literal_eval only accepts literals"})])
    assert suggest_fix(f, good, root)["verified"] is True
    bad = FakeLLM([json.dumps({"old": "    return str(eval(expression))  # expect: CWE-95",
                               "new": "    return str(eval(expression.strip()))", "explanation": "nope"})])
    assert suggest_fix(f, bad, root)["verified"] is False
