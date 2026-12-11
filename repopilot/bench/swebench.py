"""SWE-bench interop.

Real SWE-bench scoring needs the official Docker harness (one image per repo), which this
project doesn't reimplement. Instead RepoPilot writes predictions in the official format:

    python -m repopilot bench --tasks <dir> --predictions preds.jsonl
    python -m swebench.harness.run_evaluation --dataset_name princeton-nlp/SWE-bench_Lite \
        --predictions_path preds.jsonl --run_id repopilot

`instance_to_task` turns a SWE-bench instance (with the repo already checked out at its
base_commit) into a RepoPilot task, so the same agent runs on both.
"""
import json
from pathlib import Path

from .tasks import Task


def write_predictions(rows, path, model_name="repopilot"):
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps({"instance_id": r["id"], "model_name_or_path": model_name, "model_patch": r["patch"]}) + "\n")
    return path


def load_instances(path):
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    return json.loads(text) if text.lstrip().startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]


def instance_to_task(inst, checkout_dir):
    """checkout_dir: the instance's repo checked out at inst['base_commit']."""
    tests = json.loads(inst["FAIL_TO_PASS"]) if isinstance(inst.get("FAIL_TO_PASS"), str) else inst.get("FAIL_TO_PASS", [])
    return Task(inst["instance_id"], inst["problem_statement"], "pytest -q " + " ".join(tests), {}, repo_dir=str(checkout_dir))
