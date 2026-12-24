"""JavaScript and TypeScript: definitions, doc comments, imports, chunks, repo map and search."""
import pytest

from repopilot.repo import jsfamily
from repopilot.repo.chunker import chunk_file
from repopilot.repo.files import iter_files, language, main_language
from repopilot.repo.symbols import RepoMap
from repopilot.search.index import RepoIndex, SearchConfig

from conftest import write

pytestmark = pytest.mark.skipif(not jsfamily.available(), reason="needs tree-sitter-javascript/typescript")

APP = {
    "src/server.js": """\
const express = require('express');
const { loadUser } = require('./users');
const cache = require('./cache.js');

const app = express();

/**
 * Starts the HTTP server on the given port.
 * @param {number} port
 */
function start(port) {
  app.get('/user/:id', async (req, res) => res.json(await loadUser(req.params.id)));
  return app.listen(port);
}

module.exports = { start };
""",
    "src/users.js": """\
/** Loads a user record from the database by its id. */
exports.loadUser = async function (id) {
  return db.find(id);
};
""",
    "src/cache.js": """\
class Cache {
  constructor() { this.items = new Map(); }

  /**
   * Remembers a value until it expires.
   */

  put(key, value, ttl = 60) { this.items.set(key, { value, until: Date.now() + ttl * 1000 }); }
}
module.exports = Cache;
""",
    "web/ui.js": "function showToast(text) { document.getElementById('toast').textContent = text; }\n",
    "web/page.js": "showToast('saved');\n",
    "web/vendor.min.js": "!function(e){e.x=1}(window);\n",
}

TS = """\
export interface Settings { port: number; host?: string }
export type Id = string | number;

/** Reads the settings file and fills in defaults. */
export async function loadSettings(path: string): Promise<Settings> {
  return { port: 8080 };
}

export abstract class Repo<T> {
  abstract find(id: Id): T;
  private onEvent = (e: Event): void => { this.find(String(e)); };
}
"""


@pytest.fixture
def app(tmp_path):
    return write(tmp_path, APP)


def test_javascript_definitions_in_their_many_forms():
    src = ("export default class Store { get(k) { return 1 } static make = () => new Store() }\n"
           "const f = async (x) => x;\nlet g = function named() {}\nexports.h = function () {}\n"
           "Foo.prototype.bar = function () {}\nmodule.exports = { b() {}, c: () => 1 };\n"
           "const api = { load: async () => {} };\nexport const k = () => {};\n")
    names = [(d.name, d.kind) for d in jsfamily.definitions(jsfamily.parse("a.js", src))]
    assert names == [("Store", "class"), ("Store.get", "method"), ("Store.make", "method"), ("f", "function"),
                     ("g", "function"), ("h", "function"), ("Foo.bar", "method"), ("b", "function"),
                     ("c", "function"), ("api.load", "method"), ("k", "function")]


def test_typescript_definitions_and_declarations():
    defs = {d.name: d for d in jsfamily.definitions(jsfamily.parse("s.ts", TS))}
    assert defs["Settings"].kind == "interface" and defs["Id"].kind == "type"
    assert defs["loadSettings"].doc == "Reads the settings file and fills in defaults."
    assert defs["loadSettings"].signature == "export async function loadSettings(path: string): Promise<Settings>"
    assert not defs["Repo.find"].has_body and defs["Repo.onEvent"].kind == "method"


def test_jsdoc_summary_skips_tags_and_allows_one_blank_line():
    p = jsfamily.parse("c.js", APP["src/cache.js"])
    assert {d.name: d.doc for d in jsfamily.definitions(p)}["Cache.put"] == "Remembers a value until it expires."
    tags_only = jsfamily.parse("t.js", "/**\n * @param {number} x\n */\nfunction f(x) {}\n")
    assert jsfamily.definitions(tags_only)[0].doc == ""


def test_imports_and_their_files():
    p = jsfamily.parse("src/server.js", APP["src/server.js"])
    assert jsfamily.imports(p) == [("express", True), ("./users", False), ("./cache.js", False)]
    files = ["src/users.ts", "src/cache.js", "lib/index.js"]
    assert jsfamily.resolve_import("./users.js", "src/server.js", files) == "src/users.ts"   # TS compiles .js imports
    assert jsfamily.resolve_import("../lib", "src/server.js", files) == "lib/index.js"
    assert jsfamily.resolve_import("express", "src/server.js", files) is None


def test_files_languages_and_generated_code(app):
    assert "web/vendor.min.js" not in iter_files(app)
    assert language("a.tsx") == "typescript" and language("a.cjs") == "javascript"
    assert main_language(iter_files(app)) == "JavaScript"
    assert main_language(["a.ts", "b.ts", "c.js"]) == "TypeScript"
    assert main_language(["a.py", "b.js"]) == "Python"


def test_chunks_are_whole_functions(app):
    chunks = chunk_file("src/server.js", APP["src/server.js"])
    start = next(c for c in chunks if c.name == "start")
    assert start.kind == "function" and start.doc == "Starts the HTTP server on the given port."
    assert "app.listen(port)" in start.text and start.start == 7          # the JSDoc belongs to it


def test_repo_map_follows_imports(app):
    m = RepoMap(app)
    assert m.links["src/server.js"] == {"src/users.js", "src/cache.js"}
    assert m.links["web/page.js"] == {"web/ui.js"}          # browser scripts share globals: name links
    text = m.render()
    assert "class Cache" in text and "    put(key, value, ttl = 60)" in text


def test_search_finds_javascript_code(app):
    idx = RepoIndex.build(app)
    top = idx.search("load a user record from the database", SearchConfig(top_k=3))
    assert top[0].name == "loadUser" and top[0].path == "src/users.js"


def test_without_the_grammars_javascript_is_searched_as_text(monkeypatch):
    def missing(grammar):
        raise jsfamily.Unavailable("not installed")
    monkeypatch.setattr(jsfamily, "_parser", missing)
    assert {c.kind for c in chunk_file("src/server.js", APP["src/server.js"])} == {"text"}
