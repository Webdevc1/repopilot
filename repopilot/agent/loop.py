"""The agent loop: think, pick a tool, look at the result, repeat.

Protocol: every model reply is ONE JSON object {"thought": ..., "tool": ..., "args": {...}}.
Plain JSON (instead of a vendor's function-calling API) works with any OpenAI-compatible
server, including ServeLLM and small local models.

Context compaction: old tool outputs are the bulk of the prompt and rarely needed again, so
once the conversation passes a size budget, all but the last few observations are replaced by
a one-line stub. Every step is appended to a JSONL trajectory file for debugging and analysis.

Guards for small models, from reading their trajectories: an action repeated with the same
result gets a warning, and the attempt stops if it keeps repeating; finishing right after an
edit, without running anything, is refused once; and when the tests pass after an edit the
model is reminded that it can finish.
"""
import json
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..llm import extract_json
from ..repo.files import iter_files, main_language
from .tools import Tools, describe_tools
from .workspace import Workspace

SYSTEM = """You are RepoPilot, an autonomous software engineer working in a copy of a {lang} repository.
Your job: resolve the task below by editing the code. Work step by step:
explore (repo_map, search, grep, read_file) -> make the smallest correct change (edit) -> run the tests (run) -> finish.
Don't edit tests to make them pass. If a test command is given, run it before you finish.
Before you finish, check your change against every example in the task, not only the existing tests.
If an action fails, don't repeat it unchanged: read the file again or try a different approach.{hint}

Tools:
{tools}

Reply with ONE JSON object and nothing else:
{{"thought": "your reasoning", "tool": "<tool name>", "args": {{...}}}}"""

_CFAMILY_HINT = ("\nTo find the tests, look for run_tests.py, a Makefile (make test), CMakeLists.txt (cmake -S . -B build, "
                 "cmake --build build, then ctest --test-dir build) or a tests/ folder. A declaration in a header and "
                 "its definition in a .c/.cpp file must stay in sync.")
_JS_HINT = ("\nTo find the tests, look at package.json's \"scripts\" (npm test) or a test/ or __tests__/ folder; "
            "run one test file with npx jest <file> or node --test <file>. Keep import/export style as the file has it.")
HINTS = {"C": _CFAMILY_HINT, "C++": _CFAMILY_HINT, "JavaScript": _JS_HINT, "TypeScript": _JS_HINT}


@dataclass
class AgentConfig:
    max_steps: int = 30
    temperature: float = 0.0
    seed: int | None = None
    context_budget: int = 60000          # characters of conversation before compaction
    keep_recent: int = 6                 # observations kept verbatim
    max_observation: int = 8000
    max_tokens: int = 1500
    warn_repeats: int = 2                # same action, same result: warn from the 2nd time
    stop_repeats: int = 5                # ... and stop the attempt at the 5th


@dataclass
class AgentResult:
    finished: bool
    summary: str
    diff: str
    steps: int
    passed: bool | None = None
    test_output: str = ""
    usage: dict = field(default_factory=dict)
    seconds: float = 0.0
    trajectory: str | None = None


def compact(messages, budget, keep_recent):
    """Replace old observations with stubs until the conversation fits the budget."""
    if sum(len(m["content"]) for m in messages) <= budget:
        return messages
    obs = [i for i, m in enumerate(messages) if m["role"] == "user" and m["content"].startswith("Observation")]
    out = [dict(m) for m in messages]
    for i in obs[:-keep_recent] if keep_recent else obs:
        c = out[i]["content"]
        if not c.startswith("Observation (elided"):
            first = c.split("\n", 2)[1][:120] if "\n" in c else ""
            out[i]["content"] = f"Observation (elided, {len(c)} chars): {first}"
        if sum(len(m["content"]) for m in out) <= budget:
            break
    return out


class Agent:
    def __init__(self, llm, cfg: AgentConfig | None = None):
        self.llm = llm
        self.cfg = cfg or AgentConfig()

    def solve(self, ws: Workspace, task: str, test_cmd: str | None = None, trajectory_path=None) -> AgentResult:
        cfg, tools, t0 = self.cfg, Tools(ws), time.time()
        usage0 = dict(getattr(self.llm, "usage", {}))
        task_text = task + (f"\n\nTest command: {test_cmd}" if test_cmd else "")
        lang = main_language(iter_files(ws.root))
        messages = [{"role": "system", "content": SYSTEM.format(tools=describe_tools(), lang=lang, hint=HINTS.get(lang, ""))},
                    {"role": "user", "content": "Task:\n" + task_text}]
        traj = open(trajectory_path, "a", encoding="utf-8") if trajectory_path else None
        finished, summary, step, bad = False, "", 0, 0
        seen, edited, warned_finish = Counter(), False, False
        try:
            for step in range(1, cfg.max_steps + 1):
                messages = compact(messages, cfg.context_budget, cfg.keep_recent)
                reply = self.llm.chat(messages, temperature=cfg.temperature, max_tokens=cfg.max_tokens,
                                      seed=None if cfg.seed is None else cfg.seed + step)
                action = extract_json(reply)
                messages.append({"role": "assistant", "content": reply})
                if not action or "tool" not in action:
                    bad += 1
                    obs = 'error: reply with one JSON object like {"thought": "...", "tool": "read_file", "args": {"path": "x.py"}}'
                    if bad >= 3:
                        summary = "stopped: 3 replies in a row weren't one JSON action"
                else:
                    bad = 0
                    tool, args = action.get("tool"), action.get("args") or {}
                    if tool == "finish" and edited and not warned_finish:
                        warned_finish = True
                        how = f"the tests ({test_cmd})" if test_cmd else "the tests, or a quick check of the task's example,"
                        obs = (f"error: you changed code since you last ran anything. Run {how} "
                               "and make sure the task's examples work, then finish.")
                    else:
                        obs = tools.call(tool, args)
                    if tool == "finish" and not obs.startswith("error"):
                        finished, summary = True, str(args.get("summary", ""))
                    elif tool in ("edit", "write_file") and not obs.startswith("error"):
                        edited = True
                    elif tool == "run":
                        if edited and obs.startswith("exit code 0") and _is_test_run(args.get("command", ""), test_cmd):
                            obs += "\nThe tests pass. If your change fixes everything the task describes, call finish."
                        edited = False
                    key = json.dumps([tool, args, obs[:1000]], sort_keys=True, default=str)
                    seen[key] += 1
                    if seen[key] >= cfg.stop_repeats:
                        summary = f"stopped: the same {tool} action gave the same result {seen[key]} times"
                        obs += "\n" + summary
                    elif seen[key] >= cfg.warn_repeats:
                        obs += (f"\nwarning: you already did exactly this {seen[key] - 1} time(s) and got the same "
                                "result. Repeating it won't help: read the file again, look elsewhere, or change your approach.")
                if traj:
                    row = {"step": step, "time": round(time.time() - t0, 2),
                           "thought": (action or {}).get("thought"), "tool": (action or {}).get("tool"),
                           "args": (action or {}).get("args"), "observation": obs[:2000]}
                    if not action or "tool" not in action:
                        row["reply"] = reply[:1500]                  # to see why it wasn't usable
                    traj.write(json.dumps(row) + "\n")
                if finished or summary.startswith("stopped:"):
                    break
                messages.append({"role": "user", "content": f"Observation (step {step}):\n{obs[:cfg.max_observation]}"})
        finally:
            if traj:
                traj.close()
        passed, test_out = None, ""
        if test_cmd:
            code, test_out = ws.run(test_cmd)
            passed = code == 0
        usage = {k: getattr(self.llm, "usage", {}).get(k, 0) - usage0.get(k, 0) for k in usage0}
        return AgentResult(finished, summary, ws.diff(), step, passed, test_out, usage, round(time.time() - t0, 2),
                           str(trajectory_path) if trajectory_path else None)


def _is_test_run(command, test_cmd):
    """Whether a run command is a test run: the task's test command, or a usual test runner."""
    c = " ".join(command.split())
    return bool(c) and (c == " ".join((test_cmd or "").split()) or
                        any(w in c for w in ("pytest", "run_tests", "ctest", "make test", "make check")))


def best_of_n(llm, repo, task, test_cmd=None, n=3, cfg: AgentConfig | None = None, traj_dir=None, keep=False,
              stop_early=False):
    """Run n independent attempts (different temperature/seed); pick one that passes the tests,
    preferring the smallest diff. stop_early stops at the first passing attempt.
    Returns (best_result, best_workspace_or_None, all_results)."""
    base = cfg or AgentConfig()
    attempts = []
    for k in range(n):
        c = AgentConfig(**{**base.__dict__, "temperature": 0.0 if k == 0 else 0.7, "seed": 1000 * (k + 1)})
        ws = Workspace(repo)
        path = Path(traj_dir) / f"attempt{k}.jsonl" if traj_dir else None
        r = Agent(llm, c).solve(ws, task, test_cmd, path)
        attempts.append((r, ws))
        if r.passed and stop_early:
            break
    ranked = sorted(attempts, key=lambda a: (not a[0].passed, not a[0].finished, not a[0].diff, len(a[0].diff)))
    best, best_ws = ranked[0]
    for r, ws in attempts:
        if ws is not best_ws or not keep:
            ws.close()
    return best, (best_ws if keep else None), [r for r, _ in attempts]
