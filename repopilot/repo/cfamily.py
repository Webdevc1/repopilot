"""C and C++ through tree-sitter: definitions, doc comments, includes, names used, syntax errors.

tree-sitter is the incremental parser behind GitHub's code navigation. It always returns a tree,
even for code it can't fully parse (it marks the broken spots with ERROR nodes), which matters for
C and C++: macros and templates often confuse a parser that never runs the preprocessor.

`.c` files use the C grammar and C++ extensions use the C++ grammar. A `.h` file can be either, so
it is parsed both ways and the tree with fewer errors wins.
"""
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

C_EXTS = {".c"}
CPP_EXTS = {".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".ipp", ".inl", ".tpp"}
HEADER_EXTS = {".h"}
EXTS = C_EXTS | CPP_EXTS | HEADER_EXTS

_TRANSPARENT = {"preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef"}
_RECORDS = {"class_specifier": "class", "struct_specifier": "struct", "union_specifier": "union",
            "enum_specifier": "enum"}
_DECLARATORS = {"pointer_declarator", "reference_declarator", "parenthesized_declarator",
                "attributed_declarator", "init_declarator"}


class Unavailable(RuntimeError):
    pass


@lru_cache(maxsize=None)
def _parser(lang):
    try:
        from tree_sitter import Language, Parser
        mod = __import__("tree_sitter_cpp" if lang == "cpp" else "tree_sitter_c")
    except ImportError as e:
        raise Unavailable("C/C++ support needs: pip install tree-sitter tree-sitter-c tree-sitter-cpp") from e
    return Parser(Language(mod.language()))


def available() -> bool:
    try:
        _parser("cpp")
        _parser("c")
        return True
    except Unavailable:
        return False


def _errors(node):
    """Number of ERROR and MISSING nodes under node."""
    if not node.has_error:
        return 0
    n, stack = 0, [node]
    while stack:
        x = stack.pop()
        if x.type == "ERROR" or x.is_missing:
            n += 1
        stack.extend(c for c in x.children if c.has_error or c.is_missing)
    return n


@dataclass
class Parsed:
    tree: object
    src: bytes
    lang: str                       # "c" or "cpp", the grammar that was used

    @property
    def root(self):
        return self.tree.root_node

    def text(self, node) -> str:
        return self.src[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def errors(self) -> int:
        return _errors(self.root)

    def error_lines(self):
        out, stack = set(), [self.root]
        while stack:
            x = stack.pop()
            if x.type == "ERROR" or x.is_missing:
                out.add(x.start_point[0] + 1)
            stack.extend(c for c in x.children if c.has_error or c.is_missing or c.type == "ERROR")
        return sorted(out)


def grammar_for(path) -> str | None:
    ext = Path(path).suffix.lower()
    return "c" if ext in C_EXTS else "cpp" if ext in CPP_EXTS else "h" if ext in HEADER_EXTS else None


_ANNOTATION = re.compile(r"(?<=[\w)\]])(\s+)([A-Z][A-Z0-9_]{2,}\s*\((?:[^()]|\([^()]*\))*\))"
                         r"(?=\s*(?:[;{=,:]|[A-Z][A-Z0-9_]{2,}\s*\(|\bconst\b|\boverride\b|$))", re.M)
_NOT_DECLARATORS = {"return", "else", "case", "throw", "co_return", "co_yield", "sizeof", "goto", "new", "delete"}


def mask_annotations(source: str) -> str:
    """Blank out annotation macros after a declarator, such as `int n GUARDED_BY(mu);` or
    `void F() EXCLUSIVE_LOCKS_REQUIRED(mu) {`. They expand to nothing, but a parser that never runs
    the preprocessor sees a syntax error. The text is replaced by spaces so every line and column
    stays where it was."""
    def directive(text, pos):                         # leave #define FOO_EXPORT ... alone
        return text[text.rfind("\n", 0, pos) + 1:pos].lstrip().startswith("#")

    def blank(m):
        before = source[max(0, m.start() - 12):m.start()].split()
        if (before and before[-1] in _NOT_DECLARATORS) or not m.group(2).isascii() or directive(source, m.start()):
            return m.group(0)
        return m.group(1) + "".join(ch if ch == "\n" else " " for ch in m.group(2))
    out = _ANNOTATION.sub(blank, source) if "(" in source else source
    out = _EXPORT.sub(lambda m: m.group(0) if directive(out, m.start()) else " " * len(m.group(0)), out)
    # class SCOPED_LOCKABLE MutexLock {: between `class` and the name, an all-caps word is an attribute
    return _CLASS_ATTR.sub(lambda m: m.group(1) + " " * len(m.group(2)), out)


_CLASS_ATTR = re.compile(r"(\b(?:class|struct|union)\s+)([A-Z][A-Z0-9_]+)(?=\s+[A-Za-z_]\w*\s*(?:[:{]|\bfinal\b))")


# Export and attribute macros written before a declaration or a class name, such as
# `LEVELDB_EXPORT void F();` or `class FOO_API Bar {`. Only these suffixes are masked: other
# all-caps words can be real types (PROCESS_INFORMATION, FILE).
_EXPORT = re.compile(r"\b(?:[A-Z][A-Z0-9_]*_(?:EXPORT|EXPORTS|API|EXTERN|IMPORT|DLL|PUBLIC|HIDDEN|VISIBLE|LOCAL|"
                     r"INLINE|FORCEINLINE|NOINLINE|DEPRECATED|NODISCARD|NORETURN|UNUSED|CDECL|STDCALL|FUNC|DDEF)|"
                     r"WINAPI|APIENTRY|CALLBACK)\b(?=[ \t]+[A-Za-z_])")


def parse(path, source: str) -> Parsed:
    src = mask_annotations(source).encode("utf-8")
    g = grammar_for(path) or "cpp"
    if g != "h":
        return Parsed(_parser(g).parse(src), src, g)
    a = Parsed(_parser("cpp").parse(src), src, "cpp")
    if not a.root.has_error:
        return a
    b = Parsed(_parser("c").parse(src), src, "c")
    return b if b.errors() < a.errors() else a


# -- definitions ----------------------------------------------------------------------------------
@dataclass
class CDef:
    name: str                       # f, Class, Class::method (qualified as written or by its class)
    kind: str                       # function | method | class | struct | union | enum | macro | declaration
    start: int                      # 1-based first line, including template<...> and the doc comment
    end: int
    line: int                       # where the definition itself starts (after the doc comment)
    signature: str
    doc: str = ""
    has_body: bool = True


def _child(node, field):
    return node.child_by_field_name(field)


def _function_declarator(d):
    while d is not None and d.type != "function_declarator":
        if d.type not in _DECLARATORS:
            return None
        nxt = _child(d, "declarator")
        if nxt is None:
            named = [c for c in d.named_children if c.type != "type_qualifier"]
            nxt = named[-1] if named else None
        d = nxt
    return d


def _clean_comment(text: str) -> str:
    lines = []
    for raw in text.splitlines():
        s = raw.strip()
        for p in ("///<", "//!<", "///", "//!", "//", "/**", "/*!", "/*"):
            if s.startswith(p):
                s = s[len(p):]
                break
        if s.endswith("*/"):
            s = s[:-2]
        s = s.strip().lstrip("*").strip()
        for tag in ("@brief", "\\brief"):
            if s.startswith(tag):
                s = s[len(tag):].strip()
        if s:
            lines.append(s)
    return " ".join(lines)


def _starts_line(node, p: Parsed) -> bool:
    """True if only whitespace comes before node on its line (so `}  // namespace x` is not a doc)."""
    line_start = p.src.rfind(b"\n", 0, node.start_byte) + 1
    return not p.src[line_start:node.start_byte].strip()


def _doc_above(node, p: Parsed):
    """(first line of the comment block right above node, its first line), or ("", None)."""
    start, block, prev = node.start_point[0], [], node.prev_named_sibling
    while prev is not None and prev.type == "comment" and prev.end_point[0] >= start - 1 and _starts_line(prev, p):
        block.insert(0, prev)
        start = prev.start_point[0]
        prev = prev.prev_named_sibling
    if not block:
        return "", None
    text = _clean_comment("\n".join(p.text(c) for c in block))
    first = text.split(". ")[0].strip()
    return (first[:200] if len(first.split()) >= 2 else ""), block[0].start_point[0] + 1


def _signature(node, body, p: Parsed) -> str:
    head = p.src[node.start_byte:(body.start_byte if body is not None else node.end_byte)]
    s = " ".join(head.decode("utf-8", "replace").split()).rstrip(";").strip()
    return s if len(s) <= 200 else s[:197] + "..."


def _name(node, p: Parsed) -> str:
    return "".join(p.text(node).split())


def definitions(p: Parsed):
    out = []

    def add(node, outer, name, kind, body, has_body=True):
        doc, doc_line = _doc_above(outer, p)
        line = outer.start_point[0] + 1
        out.append(CDef(name, kind, doc_line or line, node.end_point[0] + 1, line,
                        _signature(node, body, p), doc, has_body))

    def function(node, outer, cls):
        fd = _function_declarator(_child(node, "declarator"))
        if fd is None or _child(fd, "declarator") is None:
            return
        name = _name(_child(fd, "declarator"), p)
        if cls and "::" not in name:
            name = f"{cls}::{name}"
        add(node, outer, name, "method" if "::" in name else "function", _child(node, "body"))

    def record(node, outer, cls, name=None):
        body = _child(node, "body")
        name_node = _child(node, "name")
        name = name or (_name(name_node, p) if name_node is not None else "")
        if body is None or not name:
            return
        full = f"{cls}::{name}" if cls else name
        add(node, outer, full, _RECORDS[node.type], body)
        if node.type != "enum_specifier":
            members(body, full)

    def prototype(node, outer, cls):
        for d in node.named_children:
            fd = _function_declarator(d) if d.type in _DECLARATORS | {"function_declarator"} else None
            if fd is not None and _child(fd, "declarator") is not None:
                name = _name(_child(fd, "declarator"), p)
                if cls and "::" not in name:
                    name = f"{cls}::{name}"
                add(node, outer, name, "declaration", None, has_body=False)
                return

    def declaration(node, outer, cls):
        """declaration / field_declaration / type_definition: may hold a struct body or a prototype."""
        t = _child(node, "type")
        if t is not None and t.type in _RECORDS and _child(t, "body") is not None:
            alias = None
            if node.type == "type_definition" and _child(t, "name") is None:
                d = _child(node, "declarator")
                alias = _name(d, p) if d is not None else None
            record(t, node, cls, alias)
            return
        prototype(node, outer, cls)

    def item(child, cls):
        t = child.type
        if t == "function_definition":
            function(child, child, cls)
        elif t in _RECORDS:
            record(child, child, cls)
        elif t in ("declaration", "field_declaration", "type_definition"):
            declaration(child, child, cls)
        elif t == "template_declaration":
            inner = [c for c in child.named_children if c.type in
                     ("function_definition", "declaration", "field_declaration", *_RECORDS)]
            if inner:
                node = inner[-1]
                if node.type == "function_definition":
                    function(node, child, cls)
                elif node.type in _RECORDS:
                    record(node, child, cls)
                else:
                    declaration(node, child, cls)
        elif t in ("preproc_function_def", "preproc_def") and not cls:
            n = _child(child, "name")
            if n is not None and (t == "preproc_function_def" or _child(child, "value") is not None):
                add(child, child, p.text(n), "macro", _child(child, "value"))
        elif t == "namespace_definition":
            body = _child(child, "body")
            if body is not None:
                scope(body, cls)
        elif t == "linkage_specification":
            body = _child(child, "body")
            if body is not None:
                (scope(body, cls) if body.type == "declaration_list" else item(body, cls))
        elif t in _TRANSPARENT:
            scope(child, cls)

    def scope(node, cls):
        for child in node.named_children:
            item(child, cls)

    def members(body, cls):
        scope(body, cls)

    scope(p.root, None)
    return sorted(out, key=lambda d: (d.start, d.end))


# -- names, includes, helpers ---------------------------------------------------------------------
_NAME_TYPES = {"identifier", "type_identifier", "field_identifier", "namespace_identifier"}


def names_used(p: Parsed):
    out, cursor = set(), p.tree.walk()
    while True:
        node = cursor.node
        if node.type in _NAME_TYPES:
            out.add(p.text(node))
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return out


def includes(p: Parsed):
    """[(path, is_system)] for every #include, in order."""
    out, stack = [], [p.root]
    while stack:
        node = stack.pop()
        if node.type == "preproc_include":
            path = _child(node, "path")
            if path is not None:
                text = p.text(path)
                out.append((text.strip('"<>'), text.startswith("<")))
            continue
        if node.type in ("translation_unit", "declaration_list", "linkage_specification", "namespace_definition") \
                or node.type in _TRANSPARENT:
            stack.extend(reversed(node.named_children))
    return out


def enclosing_function(p: Parsed, line: int):
    """(start, end) lines of the innermost function body around line, or None."""
    best, stack = None, [p.root]
    while stack:
        node = stack.pop()
        s, e = node.start_point[0] + 1, node.end_point[0] + 1
        if not s <= line <= e:
            continue
        if node.type in ("function_definition", "lambda_expression"):
            best = (s, e)
        stack.extend(node.named_children)
    return best


def resolve_include(name, including_file, all_files):
    """The repo file an #include "name" refers to: next to the includer first, then any path that
    ends with name (include directories are usually not configured anywhere we can read)."""
    here = Path(including_file).parent
    candidate = (here / name).as_posix()
    files = set(all_files)
    if candidate in files:
        return candidate
    ends = [f for f in all_files if f == name or f.endswith("/" + name)]
    return min(ends, key=len) if ends else None
