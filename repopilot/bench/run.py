"""Run the agent on benchmark tasks and score it the SWE-bench way (hidden tests must pass)."""
import json
import shutil
import tempfile
import time
from pathlib import Path

from ..agent.loop import Agent, AgentConfig, best_of_n
from ..agent.workspace import Workspace


def check_hidden(ws: Workspace, task):
    """Drop the hidden tests into the workspace (overwriting anything the agent wrote there) and run them.
    The test command may be several steps joined by ' && ' (configure, build, test); it comes from the
    benchmark, not the model, and each step still runs as one plain command."""
    for p, text in task.hidden_tests.items():
        ws.write(p, text)
    outs, steps = [], task.test_cmd.split(" && ")
    for step in steps:
        code, out = ws.run(step, timeout=ws.timeout if len(steps) == 1 else max(ws.timeout, 600))   # builds are slow
        outs.append(out)
        if code != 0:
            break
    return code == 0, "".join(outs)[-6000:]


def run_task(task, llm, cfg: AgentConfig | None = None, n=1, out_dir=None, docker=None):
    t0 = time.time()
    src = Path(tempfile.mkdtemp(prefix=f"task-{task.id}-"))
    task.materialize(src)
    traj = Path(out_dir) / "trajectories" / task.id if out_dir else None
    if traj:
        traj.mkdir(parents=True, exist_ok=True)
        for old in traj.glob("attempt*.jsonl"):          # trajectories are appended to: start this run fresh
            old.unlink()
    visible_cmd = None                    # the agent isn't told the hidden test command; it finds tests itself
    if n == 1:
        ws = Workspace(src, docker=docker)
        result = Agent(llm, cfg).solve(ws, task.issue, visible_cmd, traj / "attempt0.jsonl" if traj else None)
        attempts = [result]
    else:
        result, ws, attempts = best_of_n(llm, src, task.issue, visible_cmd, n=n, cfg=cfg, traj_dir=traj, keep=True)
    try:
        patch = ws.diff(exclude=set(task.hidden_tests))
        resolved, out = check_hidden(ws, task)
    finally:
        ws.close()
    shutil.rmtree(src, ignore_errors=True)
    return {"id": task.id, "resolved": resolved, "finished": result.finished, "steps": result.steps,
            "attempts": len(attempts), "seconds": round(time.time() - t0, 1), "usage": result.usage,
            "patch": patch, "test_tail": out[-1500:]}


def run_bench(tasks, llm, cfg=None, n=1, out_dir="benchmarks/agent_run", docker=None, log=print):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(out / "results.jsonl", "w", encoding="utf-8") as f:
        for t in tasks:
            r = run_task(t, llm, cfg, n, out, docker)
            rows.append(r)
            f.write(json.dumps(r) + "\n")
            log(f"{'PASS' if r['resolved'] else 'FAIL'}  {t.id}  ({r['steps']} steps, {r['seconds']}s)")
    (out / "summary.md").write_text(summary(rows), encoding="utf-8")
    return rows


def summary(rows):
    n = max(len(rows), 1)
    solved = sum(r["resolved"] for r in rows)
    toks = sum(r["usage"].get("prompt_tokens", 0) + r["usage"].get("completion_tokens", 0) for r in rows)
    lines = [f"**Resolved: {solved}/{len(rows)} ({100 * solved / n:.0f}%)**  ",
             f"Average steps: {sum(r['steps'] for r in rows) / n:.1f}, average time: {sum(r['seconds'] for r in rows) / n:.1f}s"
             + (f", tokens per task: {toks / n:,.0f}" if toks else "") + "  "]
    cached = sum(r["usage"].get("cached", 0) for r in rows)
    if cached:
        calls = cached + sum(r["usage"].get("calls", 0) for r in rows)
        lines.append(f"Model replies reused from the cache: {cached} of {calls} (identical requests to an earlier run;"
                     " time and tokens count only the new ones)")
    lines += ["",
             "| Task | Resolved | Steps | Seconds |", "| --- | --- | --- | --- |"]
    lines += [f"| {r['id']} | {'yes' if r['resolved'] else 'no'} | {r['steps']} | {r['seconds']} |" for r in rows]
    return "\n".join(lines) + "\n"


def self_check(tasks, docker=None):
    """Sanity-check the benchmark itself: hidden tests must FAIL on the buggy repo and PASS with the
    reference fix. A task that fails this would give meaningless scores."""
    report = []
    for t in tasks:
        src = Path(tempfile.mkdtemp())
        t.materialize(src)
        with Workspace(src, docker=docker) as ws:
            before, _ = check_hidden(ws, t)
            for p, text in t.solution.items():
                ws.write(p, text)
            after, out = check_hidden(ws, t)
        shutil.rmtree(src, ignore_errors=True)
        report.append((t.id, before, after, out[-800:]))
    return report
