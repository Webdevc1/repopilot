"""The JavaScript/TypeScript scanner: labeled development cases and the ideas it relies on."""
import json
import re
import shutil
from pathlib import Path

import pytest

from repopilot.agent.tools import Tools
from repopilot.agent.workspace import Workspace
from repopilot.llm import FakeLLM
from repopilot.repo import jsfamily
from repopilot.scan.jstaint import scan_files
from repopilot.scan.triage import suggest_fix, triage
from repopilot.scan.sarif import to_sarif
from repopilot.scan.taint import scan

pytestmark = pytest.mark.skipif(not jsfamily.available(), reason="needs tree-sitter-javascript/typescript")
CASES = Path(__file__).parent / "scan_cases_js"


def expected():
    out = set()
    for f in sorted(CASES.iterdir()):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            for m in re.finditer(r"// expect: (CWE-\d+)", line):
                out.add((f.name, i, m.group(1)))
    return out


def cwes(code, name="app.js", extra=()):
    files = [(name, code)] + list(extra)
    return [(f.line, f.cwe) for f in scan_files(files) if f.file == name]


EXPRESS = "const express = require('express');\nconst app = express();\n"


def test_dev_cases_all_found_with_no_false_alarms():
    found = {(f.file, f.line, f.cwe) for f in scan(CASES)}
    assert found == expected()


def test_route_handlers_and_destructured_requests():
    code = EXPRESS + ("const { exec } = require('child_process');\n"
                      "app.get('/a', ({ query }, res) => exec(query.cmd));\n"
                      "app.post('/b', (req, res) => { const { body: { path } } = req; exec('cat ' + path); });\n"
                      "app.get('/c', (req, res) => { const n = Number(req.query.n); exec('seq ' + n); });\n")
    assert cwes(code) == [(4, "CWE-78"), (5, "CWE-78")]


def test_cleaning_is_per_sink():
    """escapeHtml makes text safe in HTML, not in a shell command."""
    code = EXPRESS + ("const { exec } = require('child_process');\nconst escapeHtml = require('escape-html');\n"
                      "app.get('/a', (req, res) => {\n  const name = escapeHtml(req.query.name);\n"
                      "  res.send('<b>' + name + '</b>');\n  exec('echo ' + name);\n});\n")
    assert cwes(code) == [(8, "CWE-78")]


def test_validation_checks_clean_what_they_check():
    code = EXPRESS + ("const { execSync } = require('child_process');\nconst OK = new Set(['a', 'b']);\n"
                      "app.get('/a', (req, res) => {\n  const t = req.query.t;\n  if (!OK.has(t)) return res.sendStatus(400);\n"
                      "  execSync('run ' + t);\n});\n"
                      "app.get('/b', (req, res) => {\n  const t = req.query.t;\n  if (/^[a-z]+$/.test(t)) execSync('run ' + t);\n"
                      "  if (/[a-z]+/.test(t)) execSync('run ' + t);\n});\n"            # not anchored: no check
                      "app.get('/c', (req, res) => {\n  const t = req.query.t;\n  if (!isSafeName(t)) throw new Error('no');\n"
                      "  execSync('run ' + t);\n});\n")
    assert cwes(code) == [(13, "CWE-78")]


def test_taint_crosses_helpers_and_files():
    lib = ("const fs = require('fs');\nfunction load(name) {\n  return fs.readFileSync('/data/' + name);\n}\n"
           "function cleaned(s) { return parseInt(s, 10); }\nfunction pick(req) { return req.body.file; }\n"
           "module.exports = { load, cleaned, pick };\n")
    app = EXPRESS + ("const { load, cleaned, pick } = require('./lib');\n"
                     "app.get('/a', (req, res) => res.json(load(req.query.f)));\n"
                     "app.get('/b', (req, res) => res.json(load(cleaned(req.query.f))));\n"
                     "app.get('/c', (req, res) => res.json(load(pick(req))));\n")
    found = {(f.file, f.line, f.cwe, f.path[0].note) for f in scan_files([("app.js", app), ("lib.js", lib)])}
    assert found == {("lib.js", 3, "CWE-22", "user input: req.query")}         # /a; /c reaches the same line
    paths = [f.path for f in scan_files([("app.js", app.replace("/a'", "/x'").replace("load(req.query.f)", "load('x')")),
                                         ("lib.js", lib)])]
    assert paths and "returned by pick()" in " ".join(s.note for s in paths[0])


def test_closures_see_the_variables_around_them():
    """NodeGoat: a $where clause built by a nested arrow function from the outer function's parameter."""
    code = ("function byThreshold(col, userId, threshold) {\n  const criteria = () => {\n"
            "    if (threshold) return { $where: `this.stocks > '${threshold}'` };\n    return { userId };\n  };\n"
            "  return col.find(criteria()).toArray();\n}\n")
    route = EXPRESS + "const { byThreshold } = require('./dao');\napp.get('/a', (req, res) => byThreshold(db, 1, req.query.t));\n"
    found = [(f.file, f.line, f.cwe) for f in scan_files([("dao.js", code), ("app.js", route)])]
    assert found == [("dao.js", 3, "CWE-943")]


def test_urls_with_a_fixed_host_are_not_ssrf_or_open_redirects():
    code = EXPRESS + ("const axios = require('axios');\napp.get('/a', async (req, res) => {\n"
                      "  await axios.get(req.query.url);\n"
                      "  await axios.get(`https://api.example.com/v1/items?q=${req.query.q}`);\n"
                      "  const u = 'https://api.example.com/search?q=' + req.query.q;\n  await fetch(u);\n"
                      "  res.redirect('/items/' + req.query.id);\n  res.redirect(req.query.next);\n});\n")
    assert cwes(code) == [(5, "CWE-918"), (10, "CWE-601")]


def test_responses_that_are_not_html():
    code = EXPRESS + ("app.get('/a', (req, res) => {\n  res.json({ q: req.query.q });\n  res.type('text').send(req.query.q);\n"
                      "  res.send({ q: req.query.q });\n  res.sendFile(req.query.f, { root: __dirname });\n"
                      "  res.send(req.query.q);\n});\n")
    assert cwes(code) == [(8, "CWE-79")]


def test_sql_needs_sql_text_unless_the_method_says_so():
    code = EXPRESS + ("const db = require('./db');\napp.get('/a', async (req, res) => {\n"
                      "  await db.get(req.query.key);\n"                                           # key-value store
                      "  await db.get(`SELECT * FROM t WHERE id = ${req.query.id}`);\n"
                      "  await db.query('SELECT * FROM t WHERE id = $1', [req.query.id]);\n"
                      "  await db.query(req.query.sql);\n});\n")
    assert cwes(code) == [(6, "CWE-89"), (8, "CWE-89")]


def test_upload_fields_set_by_the_server_are_not_user_input():
    code = EXPRESS + ("const fs = require('fs');\napp.post('/u', (req, res) => {\n  fs.renameSync(req.file.path, 'x');\n"
                      "  fs.renameSync('y', 'store/' + req.file.originalname);\n});\n")
    assert cwes(code) == [(6, "CWE-22")]


def test_electron_ipc_and_settings():
    code = ("const { BrowserWindow, ipcMain, shell } = require('electron');\nconst { exec } = require('child_process');\n"
            "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: true } });\n"
            "ipcMain.handle('run', (event, cmd) => exec(cmd));\n"
            "ipcMain.on('open', (e, url) => { if (url.startsWith('https://')) shell.openExternal(url); });\n"
            "ipcMain.on('open2', (e, url) => shell.openExternal(url));\n")
    assert cwes(code, "main.js") == [(3, "CWE-693"), (4, "CWE-78"), (6, "CWE-78")]


def test_browser_sources_and_dom_sinks():
    code = ("const q = new URLSearchParams(location.search).get('q');\nfunction show() {\n"
            "  document.getElementById('a').innerHTML = q;\n  document.getElementById('b').textContent = q;\n"
            "  document.getElementById('c').innerHTML = DOMPurify.sanitize(q);\n}\n"
            "window.addEventListener('message', (e) => { eval(e.data); });\n")
    assert cwes(code, "page.js") == [(3, "CWE-79"), (7, "CWE-95")]


def test_typescript_and_tsx():
    ts = ("import { execSync } from 'node:child_process';\nimport { Request, Response } from 'express';\n"
          "export function handler(req: Request, res: Response): void {\n  const name = req.query.name as string;\n"
          "  execSync(`id ${name!}`);\n}\n")
    tsx = ("export const Card = () => {\n  const html = new URLSearchParams(window.location.search).get('html');\n"
           "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n};\n")
    assert cwes(ts, "h.ts") == [(5, "CWE-78")]
    assert cwes(tsx, "c.tsx") == [(3, "CWE-79")]


def test_backtracking_regex_on_user_input():
    code = EXPRESS + ("app.post('/p', (req, res) => {\n  const { routing } = req.body;\n  const bad = /([0-9]+)+#/;\n"
                      "  const ok = /^[0-9]+#$/;\n  res.json([bad.test(routing), ok.test(routing), /(a+)+$/.test('fixed')]);\n});\n")
    assert cwes(code) == [(7, "CWE-1333")]


def test_xml_external_entities():
    code = EXPRESS + ("const libxmljs = require('libxmljs');\napp.post('/x', (req, res) => {\n"
                      "  libxmljs.parseXmlString(req.body.xml, { noent: true });\n  libxmljs.parseXmlString(req.body.xml);\n});\n")
    assert cwes(code) == [(5, "CWE-611")]


def test_scan_and_sarif_include_javascript(tmp_path):
    (tmp_path / "srv.js").write_text(EXPRESS + "app.get('/e', (req, res) => res.json(eval(req.query.x)));\n")
    (tmp_path / "util.py").write_text("import os\n\ndef run(cmd):\n    os.system(cmd)\n")
    findings = scan(tmp_path)
    assert [(f.file, f.cwe) for f in findings] == [("srv.js", "CWE-95")]
    sarif = json.loads(json.dumps(to_sarif(findings)))
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "srv.js"


def test_without_the_grammars_nothing_breaks(monkeypatch):
    def missing(grammar):
        raise jsfamily.Unavailable("not installed")
    monkeypatch.setattr(jsfamily, "_parser", missing)
    assert scan_files([("a.js", "eval(location.hash)")]) == []


def test_triage_shows_the_js_handler_and_js_advice(tmp_path):
    (tmp_path / "srv.js").write_text(EXPRESS + "app.get('/p', (req, res) => {\n  const { exec } = require('child_process');\n"
                                     "  exec('ping ' + req.query.host);\n});\n")
    (tmp_path / "node_modules" / "big").mkdir(parents=True)
    (tmp_path / "node_modules" / "big" / "index.js").write_text("module.exports = 1;\n")
    (f,) = scan(tmp_path)
    llm = FakeLLM(['{"verdict": "true_positive", "confidence": 0.9, "reason": "host goes into a shell"}',
                   '{"old": "exec(\'ping \' + req.query.host);", "new": "require(\'child_process\').execFile(\'ping\', '
                   '[req.query.host]);", "explanation": "no shell"}'])
    assert triage(f, llm, tmp_path)["verdict"] == "true_positive"
    prompt = llm.calls[0][0]["content"]
    assert "```javascript" in prompt and "app.get('/p'" in prompt
    fix = suggest_fix(f, llm, tmp_path)
    assert fix["verified"] and "execFile" in fix["patched_text"]
    assert "execFile" in llm.calls[1][0]["content"]                       # the JS advice


def test_js_edits_are_syntax_checked(tmp_path):
    (tmp_path / "a.js").write_text("function add(a, b) {\n  return a + b;\n}\n")
    with Workspace(tmp_path, docker=False) as ws:
        t = Tools(ws)
        r = t.t_edit("a.js", "return a + b;\n}", "return a + b;\n")
        assert r.startswith("error: edit not applied") and "invalid JavaScript" in r
        r = t.t_edit("a.js", "function add(a, b) {", "function add(a, b) {\n  return a - b;\n}")
        assert "replaced all of add" in r and ws.read("a.js") == "function add(a, b) {\n  return a - b;\n}\n"
        if shutil.which("node"):
            assert ws.run("node -e \"console.log(require('./a.js') === undefined ? 1 : 2)\"")[0] == 0


def test_pipeline_security_check_covers_javascript(tmp_path):
    from repopilot.pipeline import security_check
    (tmp_path / "srv.js").write_text(EXPRESS + "app.get('/a', (req, res) => res.json(1));\n")
    with Workspace(tmp_path, docker=False) as ws:
        ws.write("srv.js", EXPRESS + "app.get('/a', (req, res) => res.json(eval(req.query.x)));\n")
        r = security_check(ws)
    assert r["changed_files"] == ["srv.js"] and len(r["new"]) == 1 and r["new"][0].startswith("CWE-95")


def test_found_on_real_projects_without_noise():
    """From scanning Express's examples and test suite: picking items by index, database results,
    Node's res.end without HTML, and test code are not findings; reflected HTML is."""
    code = EXPRESS + ("const db = require('./db');\nconst users = ['a', 'b'];\n"
                      "app.get('/u/:from-:to', (req, res) => res.send('users ' + users.slice(req.params.from, req.params.to).join(', ')));\n"
                      "app.get('/s/:q', (req, res) => db.sMembers(req.params.q).then((vals) => res.send(vals)));\n"
                      "app.get('/e', (req, res) => res.end(JSON.stringify(req.headers)));\n"
                      "app.get('/h', (req, res) => res.end('<p>' + req.query.q + '</p>'));\n"
                      "app.get('/r/:sub', (req, res) => res.send('requested ' + req.params.sub));\n")
    assert cwes(code) == [(8, "CWE-79"), (9, "CWE-79")]


def test_test_code_is_skipped_unless_asked(tmp_path):
    from repopilot.scan.jstaint import is_test_code, scan_path
    for rel in ("src/app.js", "test/app.test.js", "src/__tests__/a.js", "src/b.spec.ts"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("eval(location.hash)\n")
    assert [f.file for f in scan_path(tmp_path)] == ["src/app.js"]
    assert len(scan_path(tmp_path, include_tests=True)) == 4
    assert is_test_code("tests/x.js") and not is_test_code("src/contest.js") and not is_test_code("latest/x.js")


def test_rules_from_scanning_desktop_apps():
    """From scanning a set of Electron and Node apps: patterns that looked dangerous but weren't."""
    from repopilot.scan.jsrules import catastrophic
    # each repeat of (\.[a-z]+)+ must start with a dot, so the regex can't backtrack badly
    assert not catastrophic(r"/^[a-z0-9-]+(\.[a-z0-9-]+)+$/") and catastrophic(r"/^(\w+\s?)*$/")
    assert catastrophic(r"/^(a+)+$/") and catastrophic(r"/([0-9]+)+#/")
    code = ("const { ipcMain, shell } = require('electron');\nconst fs = require('fs');\n"
            "ipcMain.handle('open', (e, u) => { if (!/^(https?:|mailto:)/i.test(u)) throw new Error('no'); shell.openExternal(u); });\n"
            "ipcMain.handle('open2', (e, u) => { if (/^javascript:/i.test(u)) return; shell.openExternal(u); });\n"
            "ipcMain.handle('domain', (e, d) => /^[a-z0-9-]+(\\.[a-z0-9-]+)+$/.test(d));\n"
            "ipcMain.handle('slow', (e, d) => /^(\\w+\\s?)*$/.test(d));\n")
    assert cwes(code) == [(4, "CWE-78"), (6, "CWE-1333")]


def test_command_line_and_parent_messages():
    """A CLI writing the file it's told to, or a worker trusting its own parent, isn't a finding;
    the same argument in a shell command, or a socket message, still is."""
    code = ("const fs = require('fs');\nconst { execSync } = require('child_process');\n"
            "const [,, out, mod] = process.argv;\n"
            "fs.writeFileSync(out, 'x');\nrequire(mod);\n"
            "execSync('convert ' + out);\n"
            "process.on('message', (m) => fs.readFileSync(m.file));\n"
            "const { parentPort } = require('worker_threads');\nparentPort.on('message', (m) => fs.readFileSync(m.file));\n"
            "const ws = new (require('ws'))('wss://x');\nws.on('message', (m) => fs.readFileSync(String(m)));\n")
    assert cwes(code) == [(6, "CWE-78"), (11, "CWE-22")]


def test_project_html_escapers_and_attributes():
    """The project's own escapeHtml cleans XSS; one that leaves quotes alone is safe between tags
    but not inside an attribute."""
    code = EXPRESS + ("const esc = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));\n"
                      "function escapeHtml(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/\"/g, '&quot;'); }\n"
                      "app.get('/a', (req, res) => res.send(`<b>${esc(req.query.q)}</b>`));\n"
                      "app.get('/b', (req, res) => res.send(`<a title=\"${esc(req.query.q)}\">x</a>`));\n"
                      "app.get('/c', (req, res) => res.send('<a title=\"' + esc(req.query.q) + '\">x</a>'));\n"
                      "app.get('/d', (req, res) => res.send(`<a title=\"${escapeHtml(req.query.q)}\">x</a>`));\n")
    assert cwes(code) == [(6, "CWE-79"), (7, "CWE-79")]
