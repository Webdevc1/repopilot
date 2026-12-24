"""An LLM double-checks each finding, and proposes a fix that is VERIFIED by re-scanning.

Static analysis over-approximates: it can't tell that a value was validated by an if-check.
Triage hands the LLM the exact data-flow path plus the code, and asks for a verdict with a
reason. Precision before and after triage is what the benchmark reports.
"""
import ast
import shutil
import tempfile
from pathlib import Path

from ..llm import extract_json
from ..repo import cfamily
from ..repo.files import FENCE, IGNORE_DIRS, is_cfamily, is_jsfamily, language, treesitter_module
from .taint import scan

TRIAGE_PROMPT = """You are a security reviewer. A static analyzer reports this possible vulnerability.

Type: {title} ({cwe})
Sink: {sink} in function {function}() at {file}:{line}
Data flow:
{flow}

Code ({file}):
```{fence}
{code}
```

Is untrusted input REALLY able to reach the sink in an exploitable way? Consider validation,
allow-lists and type conversions on the path. Answer with JSON only:
{{"verdict": "true_positive" | "false_positive", "confidence": 0.0-1.0, "reason": "one sentence"}}"""

FIX_PROMPT = """Fix this vulnerability with the smallest safe change.

Type: {title} ({cwe}) at {file}:{line}, sink {sink}
Data flow:
{flow}

Code ({file}):
```{fence}
{code}
```

Reply with JSON only: {{"old": "<exact lines to replace, copied from the code>", "new": "<replacement lines>",
"explanation": "<one sentence>"}}. {advice}"""

ADVICE = {"python": "Prefer parameterized queries, argument lists instead of shell=True, allow-lists, "
                    "os.path.basename / realpath checks, yaml.safe_load, ast.literal_eval.",
          "c": "Prefer bounded copies (snprintf, strncpy with an explicit terminator), a constant format string "
               "(printf(\"%s\", s)), execv with an argument array instead of system(), allow-lists and length "
               "checks, prepared statements, and setting a pointer to NULL after free().",
          "js": "Prefer execFile/spawn with an argument array (no shell), parameterized queries (? or $1 "
                "placeholders), textContent instead of innerHTML, escaping or DOMPurify for HTML, path.basename or "
                "a resolved-path startsWith(root) check, allow-lists for redirects and URLs, JSON.parse instead of "
                "eval, and contextIsolation: true / nodeIntegration: false in Electron."}


def _context(root, finding, radius=25):
    text = (Path(root) / finding.file).read_text(encoding="utf-8")
    lines = text.splitlines()
    mod = treesitter_module(language(finding.file))
    if mod:
        try:
            span = mod.enclosing_function(mod.parse(finding.file, text), finding.line)
        except cfamily.Unavailable:
            span = None
        if span:
            return "\n".join(lines[span[0] - 1:span[1]])
        return "\n".join(lines[max(0, finding.line - radius):finding.line + radius])
    try:
        tree = ast.parse("\n".join(lines))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= finding.line <= node.end_lineno:
                return "\n".join(lines[node.lineno - 1:node.end_lineno])
    except SyntaxError:
        pass
    return "\n".join(lines[max(0, finding.line - radius):finding.line + radius])


def _fields(root, f):
    flow = "\n".join(f"  {s.file}:{s.line}  {s.note}" for s in f.path)
    lang = language(f.file)
    family = "c" if is_cfamily(lang) else "js" if is_jsfamily(lang) else "python"
    return dict(title=f.title, cwe=f.cwe, sink=f.sink, function=f.function, file=f.file, line=f.line,
                flow=flow, code=_context(root, f), fence="cpp" if family == "c" else FENCE.get(lang, "python"),
                advice=ADVICE[family])


def triage(finding, llm, root) -> dict:
    reply = llm.chat([{"role": "user", "content": TRIAGE_PROMPT.format(**_fields(root, finding))}], temperature=0)
    data = extract_json(reply) or {}
    verdict = data.get("verdict") if data.get("verdict") in ("true_positive", "false_positive") else "true_positive"
    return {"verdict": verdict, "confidence": float(data.get("confidence", 0.5)), "reason": data.get("reason", "")}


def suggest_fix(finding, llm, root) -> dict:
    """Asks for a fix, applies it to a copy, and re-scans: verified only if the finding is gone."""
    reply = llm.chat([{"role": "user", "content": FIX_PROMPT.format(**_fields(root, finding))}], temperature=0)
    data = extract_json(reply) or {}
    old, new = data.get("old"), data.get("new")
    result = {"explanation": data.get("explanation", ""), "old": old, "new": new, "verified": False}
    if not old or new is None:
        result["error"] = "no usable fix in the reply"
        return result
    work = Path(tempfile.mkdtemp(prefix="repopilot-fix-")) / "src"
    shutil.copytree(root, work, ignore=shutil.ignore_patterns(*IGNORE_DIRS))     # not node_modules or .git
    target = work / finding.file
    text = target.read_text(encoding="utf-8")
    if text.count(old) != 1:
        result["error"] = "the 'old' text does not appear exactly once"
        return result
    patched = text.replace(old, new)
    mod = treesitter_module(language(finding.file))
    if mod:
        before, after = mod.parse(finding.file, text).errors(), mod.parse(finding.file, patched).errors()
        if after > before:
            result["error"] = f"fix adds syntax errors ({before} -> {after})"
            return result
    else:
        try:
            ast.parse(patched)
        except SyntaxError as e:
            result["error"] = f"fix is not valid Python: {e}"
            return result
    target.write_text(patched, encoding="utf-8")
    still = [f for f in scan(work) if f.file == finding.file and f.cwe == finding.cwe and f.function == finding.function]
    result["verified"] = not still
    result["patched_text"] = patched
    return result
