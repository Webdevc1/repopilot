"""C and C++ support: parsing, chunking, the repo map and search."""
import pytest

from repopilot.agent import workspace
from repopilot.repo import cfamily
from repopilot.repo.chunker import chunk_file
from repopilot.repo.files import iter_files, language, main_language
from repopilot.repo.symbols import RepoMap
from repopilot.search.index import RepoIndex, SearchConfig

pytestmark = pytest.mark.skipif(not cfamily.available(), reason="needs tree-sitter-c and tree-sitter-cpp")

SAMPLE = '''#include "db/db_impl.h"
#include <vector>
#ifndef SAMPLE_H_
#define SAMPLE_H_
#define SQUARE(x) ((x) * (x))
namespace leveldb {
/// Returns the number of live files.
int CountFiles(const std::vector<int>& v) { return v.size(); }

/**
 * Opens the database at name.
 */
Status DBImpl::Open(const Options& options, const std::string& name) {
  return Status::OK();
}

template <typename T>
T Max(T a, T b) { return a > b ? a : b; }

class Cache {
 public:
  // Inserts a key into the cache.
  void Insert(const Slice& key) { size_++; }
  Handle* Lookup(const Slice& key);
 private:
  int size_;
};
typedef struct { int x, y; } Point;
extern "C" { int c_func(void) { return 0; } }
#ifdef WIN32
static void WinOnly() {}
#endif
}  // namespace leveldb
#endif
'''


def defs(src, path="db/sample.cc"):
    return {d.name: d for d in cfamily.definitions(cfamily.parse(path, src))}


def test_definitions_cover_real_cpp_shapes():
    d = defs(SAMPLE)
    assert d["CountFiles"].kind == "function" and d["CountFiles"].doc == "Returns the number of live files."
    assert d["DBImpl::Open"].kind == "method" and d["DBImpl::Open"].doc == "Opens the database at name."
    assert d["DBImpl::Open"].start == 10 and d["DBImpl::Open"].line == 13      # span starts at the doc comment
    assert d["Max"].start == 17                                                 # ... and at template <...>
    assert d["Cache"].kind == "class" and d["Cache::Insert"].kind == "method"
    assert d["Cache::Insert"].doc == "Inserts a key into the cache."
    assert d["Cache::Lookup"].kind == "declaration" and not d["Cache::Lookup"].has_body
    assert d["Point"].kind == "struct"                                         # typedef struct { } Point;
    assert {"c_func", "WinOnly", "SQUARE"} <= set(d)                           # extern "C", #ifdef, macros
    assert "SAMPLE_H_" not in d                                                # include guards are not definitions
    assert d["DBImpl::Open"].signature == "Status DBImpl::Open(const Options& options, const std::string& name)"


def test_a_trailing_comment_is_not_a_doc_comment():
    src = "namespace a {\nint f() { return 1; }\n}  // namespace a\nint g() { return 2; }\n"
    assert defs(src)["g"].doc == ""


def test_header_uses_whichever_grammar_parses_it():
    c_header = "int add(a, b) int a; int b; { return a + b; }\n"            # an old K&R C definition
    assert cfamily.parse("x.h", c_header).lang == "c"
    assert cfamily.parse("y.h", "class A { public: int f(); };\n").lang == "cpp"


def test_annotation_and_export_macros_are_masked_in_place():
    src = ('#define GUARDED_BY(x) __attribute__((guarded_by(x)))\n'
           'class LEVELDB_EXPORT DB {\n'
           ' public:\n'
           '  void Remove() EXCLUSIVE_LOCKS_REQUIRED(mutex_);\n'
           '  int n GUARDED_BY(mu);\n'
           '};\n'
           'class SCOPED_LOCKABLE Lock {\n'
           '  explicit Lock(Mutex* mu) EXCLUSIVE_LOCK_FUNCTION(mu) : mu_(mu) {}\n'
           '};\n'
           'int F() { return CHECK_LIMIT(3); }\n')
    masked = cfamily.mask_annotations(src)
    assert len(masked) == len(src) and masked.count("\n") == src.count("\n")
    assert masked.startswith("#define GUARDED_BY(x)")                          # directives stay
    assert "EXCLUSIVE_LOCKS_REQUIRED" not in masked and "LEVELDB_EXPORT" not in masked
    assert "SCOPED_LOCKABLE" not in masked and "return CHECK_LIMIT(3)" in masked
    p = cfamily.parse("db.h", src)
    assert p.errors() == 0
    assert {"DB", "DB::Remove", "Lock", "F"} <= {d.name for d in cfamily.definitions(p)}


def test_export_macros_are_masked_only_before_a_declaration():
    src = "LUAI_FUNC void luaE_step (lua_State *L);\nint handler = MY_FUNC;\n"
    masked = cfamily.mask_annotations(src)
    assert not masked.startswith("LUAI_FUNC") and "= MY_FUNC;" in masked
    assert [d.name for d in cfamily.definitions(cfamily.parse("lstate.h", src))] == ["luaE_step"]


def test_syntax_errors_are_counted_and_located():
    good = cfamily.parse("a.cpp", "int f(int x) {\n  return x + 1;\n}\n")
    bad = cfamily.parse("a.cpp", "int f(int x) {\n  return x + ;\n}\n")
    assert good.errors() == 0 and bad.errors() > 0 and bad.error_lines() == [2]


def test_cpp_chunks_follow_the_syntax_tree():
    chunks = chunk_file("db/sample.cc", SAMPLE)
    names = {(c.kind, c.name) for c in chunks}
    assert {("function", "CountFiles"), ("method", "DBImpl::Open"), ("class", "Cache"), ("function", "Max")} <= names
    assert all(not c.text.strip().startswith("#endif") for c in chunks)       # no preprocessor-only chunks
    head = chunks[0]
    assert head.kind == "module" and "#include" in head.text
    small = chunk_file("db/sample.cc", SAMPLE, max_lines=4)                    # big classes split into methods
    assert ("method", "Cache::Insert") in {(c.kind, c.name) for c in small}
    assert ("class", "Cache") in {(c.kind, c.name) for c in small}


def test_files_and_languages():
    assert language("a/b.cc") == "cpp" and language("x.hpp") == "cpp" and language("x.c") == "c"
    assert language("CMakeLists.txt") == "config" and language("Makefile") == "make"
    assert main_language(["a.cc", "a.h", "setup.py"]) == "C++" and main_language(["x.py"]) == "Python"
    assert main_language(["m.c", "m.h"]) == "C"
    assert main_language(["a.py", "b.py", "c.py", "ext/speed.cpp"]) == "Python"   # a Python package with one extension


@pytest.fixture
def kv(tmp_path):
    files = {
        "include/kv/store.h": ("#pragma once\nclass Store {\n public:\n  /// Saves a value under its key.\n"
                               "  void Put(int k, int v);\n  int Get(int k);\n};\n"),
        "src/store.cc": '#include "kv/store.h"\nvoid Store::Put(int k, int v) {}\nint Store::Get(int k) { return 0; }\n',
        "src/config.cc": ('#include <string>\n/// Parses the config file into key value pairs.\n'
                          'int ParseConfig(const std::string& text) { return text.size(); }\n'),
        "app/main.cc": '#include "kv/store.h"\nint main() { Store s; s.Put(1, 2); return s.Get(1); }\n',
        "tools/other.cc": "int Put(int k) { return k; }\nint Get(int k) { return k; }\n",
        "Makefile": "all:\n\tg++ -o kv src/*.cc app/*.cc\n",
    }
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    return tmp_path


def test_repo_map_follows_includes_not_name_collisions(kv):
    assert "Makefile" in iter_files(kv)
    m = RepoMap(kv)
    assert m.links["app/main.cc"] == {"include/kv/store.h", "src/store.cc"}   # not tools/other.cc
    assert "tools/other.cc" not in m.links["src/store.cc"]
    top = max(m.rank, key=m.rank.get)
    assert top in ("include/kv/store.h", "src/store.cc")
    text = m.render()
    assert "class Store" in text and "    void Put(int k, int v);" in text


def test_resolve_include():
    files = ["include/kv/store.h", "src/util.h", "src/a.cc"]
    assert cfamily.resolve_include("util.h", "src/a.cc", files) == "src/util.h"
    assert cfamily.resolve_include("kv/store.h", "src/a.cc", files) == "include/kv/store.h"
    assert cfamily.resolve_include("missing.h", "src/a.cc", files) is None


def test_search_finds_cpp_code(kv):
    idx = RepoIndex.build(kv)
    top = idx.search("parse the config file", SearchConfig(top_k=3))
    assert top[0].name == "ParseConfig" and top[0].doc.startswith("Parses the config file")


def test_definitions_get_the_doc_comment_of_their_declaration(kv):
    idx = RepoIndex.build(kv)
    put = next(c for c in idx.chunks if c.name == "Store::Put" and c.path == "src/store.cc")
    assert put.doc == "Saves a value under its key."
    assert "Store::Put" in [c.name for c in idx.search("where do we save a value", SearchConfig(top_k=2))]


def test_without_tree_sitter_cpp_falls_back_to_text(monkeypatch):
    def missing(lang):
        raise cfamily.Unavailable("not installed")
    monkeypatch.setattr(cfamily, "_parser", missing)
    chunks = chunk_file("db/sample.cc", SAMPLE)
    assert chunks and all(c.kind == "text" for c in chunks)


def test_docker_is_used_only_when_its_engine_answers(monkeypatch, tmp_path):
    workspace.docker_available.cache_clear()
    monkeypatch.setenv("REPOPILOT_DOCKER", "0")
    assert workspace.docker_available() is False
    workspace.docker_available.cache_clear()
    monkeypatch.delenv("REPOPILOT_DOCKER")
    fake = tmp_path / "docker"                       # a docker client whose engine is down
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    if workspace.os.name != "nt":
        assert workspace.docker_available() is False
    workspace.docker_available.cache_clear()
