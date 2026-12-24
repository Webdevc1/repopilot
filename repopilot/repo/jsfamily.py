"""JavaScript and TypeScript through tree-sitter: definitions, doc comments, imports, names used.

The same interface as cfamily.py, so chunking, the repo map, search, the agent's syntax check and
triage treat all tree-sitter languages alike. `.js .mjs .cjs .jsx` use the JavaScript grammar
(which includes JSX), `.ts .mts .cts` the TypeScript one and `.tsx` the TSX one.

JavaScript names its functions in many ways, and all of these become definitions:
`function f() {}`, `const f = () => {}`, `class A { m() {} }` (A.m), `exports.f = function`,
`module.exports = { f() {} }` (f), `Foo.prototype.m = function` (Foo.m), `const api = { load: ... }`
(api.load), with or without `export` / `export default`. TypeScript adds interfaces, type aliases,
enums and declarations without a body.
"""
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .cfamily import CDef, Parsed, Unavailable, _clean_comment, _errors, _signature, _starts_line

JS_EXTS = {".js", ".mjs", ".cjs", ".jsx"}
TS_EXTS = {".ts", ".mts", ".cts"}
TSX_EXTS = {".tsx"}
EXTS = JS_EXTS | TS_EXTS | TSX_EXTS
RESOLVE_EXTS = (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".d.ts")

_FUNCS = {"arrow_function", "function_expression", "function", "generator_function"}
_FUNC_DECLS = {"function_declaration", "generator_function_declaration"}
_CLASSES = {"class_declaration": "class", "abstract_class_declaration": "class", "class": "class",
            "interface_declaration": "interface", "type_alias_declaration": "type", "enum_declaration": "enum"}
_SIGNATURES = {"function_signature", "method_signature", "abstract_method_signature"}
FUNCTION_NODES = _FUNCS | _FUNC_DECLS | {"method_definition"}


@lru_cache(maxsize=None)
def _parser(grammar):
    try:
        from tree_sitter import Language, Parser
        if grammar == "javascript":
            import tree_sitter_javascript as mod
            lang = mod.language()
        else:
            import tree_sitter_typescript as mod
            lang = mod.language_tsx() if grammar == "tsx" else mod.language_typescript()
    except ImportError as e:
        raise Unavailable("JavaScript/TypeScript support needs: pip install tree-sitter "
                          "tree-sitter-javascript tree-sitter-typescript") from e
    return Parser(Language(lang))


def available() -> bool:
    try:
        for g in ("javascript", "typescript", "tsx"):
            _parser(g)
        return True
    except Unavailable:
        return False


def grammar_for(path) -> str | None:
    ext = Path(path).suffix.lower()
    return ("javascript" if ext in JS_EXTS else "typescript" if ext in TS_EXTS else
            "tsx" if ext in TSX_EXTS else None)


def parse(path, source: str) -> Parsed:
    grammar = grammar_for(path) or "javascript"
    src = source.encode("utf-8", "replace")
    tree = _parser(grammar).parse(src)
    if grammar == "typescript" and tree.root_node.has_error:      # .ts files with JSX-like casts
        alt = _parser("tsx").parse(src)
        if _errors(alt.root_node) < _errors(tree.root_node):
            return Parsed(alt, src, "tsx")
    return Parsed(tree, src, grammar)


# -- definitions ----------------------------------------------------------------------------------
def _doc_above(node, p: Parsed):
    """(first sentence of the comment right above node, its first line), or ("", None)."""
    start, block, prev = node.start_point[0], [], node.prev_named_sibling
    # Express and others leave a blank line between a /** JSDoc */ block and the function
    if prev is not None and prev.type == "comment" and p.text(prev).startswith("/**") \
            and prev.end_point[0] == start - 2 and _starts_line(prev, p):
        start -= 1
    while prev is not None and prev.type == "comment" and prev.end_point[0] >= start - 1 and _starts_line(prev, p):
        block.insert(0, prev)
        start = prev.start_point[0]
        prev = prev.prev_named_sibling
    if not block:
        return "", None
    text = _clean_comment("\n".join(p.text(c) for c in block))
    text = "" if text.startswith("@") else text.split(" @")[0]      # JSDoc tags (@param...) aren't the summary
    if text.startswith(("eslint", "@ts-", "prettier", "istanbul", "global ", "jshint")):
        return "", None
    first = text.split(". ")[0].strip()
    return (first[:200] if len(first.split()) >= 2 else ""), block[0].start_point[0] + 1


def _member_name(node, p: Parsed) -> str:
    """module.exports.f -> f, exports.f -> f, Foo.prototype.m -> Foo.m, a.b.c -> a.b.c"""
    parts = p.text(node).replace("?.", ".").split(".")
    parts = [x for x in parts if x not in ("prototype",)]
    while parts and parts[0] in ("module", "exports", "this", "window", "globalThis", "self"):
        parts = parts[1:]
    return ".".join(parts)


def _value_func(node):
    """The function node a value is, unwrapping parentheses, `async`, and `x as T`."""
    while node is not None and node.type in ("parenthesized_expression", "as_expression", "satisfies_expression"):
        node = node.named_children[0] if node.named_children else None
    return node if node is not None and node.type in _FUNCS else None


def definitions(p: Parsed):
    out = []

    def add(name, kind, node, outer, body):
        doc, doc_line = _doc_above(outer, p)
        start = doc_line or outer.start_point[0] + 1
        out.append(CDef(name, kind, start, outer.end_point[0] + 1, outer.start_point[0] + 1,
                        _signature(outer, body, p), doc, body is not None))

    def class_body(body, cls):
        for m in body.named_children:
            if m.type == "method_definition":
                name = m.child_by_field_name("name")
                add(f"{cls}.{p.text(name)}" if name is not None else cls, "method", m, m,
                    m.child_by_field_name("body"))
            elif m.type in ("field_definition", "public_field_definition"):
                name = m.child_by_field_name("property") or m.child_by_field_name("name")
                fn = _value_func(m.child_by_field_name("value"))
                if name is not None and fn is not None:
                    add(f"{cls}.{p.text(name)}", "method", fn, m, fn.child_by_field_name("body"))
            elif m.type in _SIGNATURES:
                name = m.child_by_field_name("name")
                if name is not None:
                    add(f"{cls}.{p.text(name)}", "method", m, m, None)

    def obj_members(obj, prefix, outer_is_exports):
        for m in obj.named_children:
            if m.type == "method_definition":
                name = m.child_by_field_name("name")
                if name is not None:
                    full = p.text(name) if outer_is_exports else f"{prefix}.{p.text(name)}"
                    add(full, "function" if outer_is_exports else "method", m, m, m.child_by_field_name("body"))
            elif m.type == "pair":
                key, fn = m.child_by_field_name("key"), _value_func(m.child_by_field_name("value"))
                if key is not None and fn is not None:
                    k = p.text(key).strip("'\"")
                    full = k if outer_is_exports else f"{prefix}.{k}"
                    add(full, "function" if outer_is_exports else "method", fn, m, fn.child_by_field_name("body"))

    def item(node, outer):
        t = node.type
        if t == "export_statement":
            decl = node.child_by_field_name("declaration") or node.child_by_field_name("value")
            if decl is not None:
                item(decl, node)
            else:
                for c in node.named_children:
                    if c.type in _FUNC_DECLS or c.type in _CLASSES or c.type in _FUNCS:
                        item(c, node)
            return
        if t in ("ambient_declaration", "internal_module", "module"):   # declare ..., namespace X {}
            for c in node.named_children:
                if c.type == "statement_block":
                    for s in c.named_children:
                        item(s, s)
                else:
                    item(c, node)
            return
        if t in _FUNC_DECLS or (t in _FUNCS and outer is not node):
            name = node.child_by_field_name("name")
            add(p.text(name) if name is not None else "default", "function", node, outer,
                node.child_by_field_name("body"))
        elif t in _SIGNATURES or t == "function_signature":
            name = node.child_by_field_name("name")
            if name is not None:
                add(p.text(name), "function", node, outer, None)
        elif t in _CLASSES:
            name = node.child_by_field_name("name")
            cname = p.text(name) if name is not None else "default"
            kind = _CLASSES[t]
            body = node.child_by_field_name("body")
            add(cname, kind, node, outer, body)
            if body is not None and kind == "class":
                class_body(body, cname)
        elif t in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                if d.type != "variable_declarator":
                    continue
                name, value = d.child_by_field_name("name"), d.child_by_field_name("value")
                if name is None or value is None or name.type != "identifier":
                    continue
                fn = _value_func(value)
                if fn is not None:
                    add(p.text(name), "function", fn, outer if outer is not node else node, fn.child_by_field_name("body"))
                elif value.type == "class":
                    body = value.child_by_field_name("body")
                    add(p.text(name), "class", value, outer if outer is not node else node, body)
                    if body is not None:
                        class_body(body, p.text(name))
                elif value.type == "object":
                    obj_members(value, p.text(name), False)
        elif t == "expression_statement":
            e = node.named_children[0] if node.named_children else None
            if e is not None and e.type == "assignment_expression":
                left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
                if left is None or right is None or left.type != "member_expression":
                    return
                target = p.text(left).replace(" ", "")
                fn = _value_func(right)
                if fn is not None:
                    name = _member_name(left, p)
                    kind = "method" if "." in name else "function"
                    add(name or "default", kind, fn, node, fn.child_by_field_name("body"))
                elif right.type == "object" and target in ("module.exports", "exports"):
                    obj_members(right, "", True)

    for child in p.root.named_children:
        item(child, child)
    return sorted(out, key=lambda d: (d.start, d.end))


# -- names, imports, helpers ----------------------------------------------------------------------
_NAME_TYPES = {"identifier", "property_identifier", "type_identifier", "shorthand_property_identifier",
               "shorthand_property_identifier_pattern"}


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


def _string_value(node, p: Parsed):
    if node is not None and node.type == "string":
        return p.text(node)[1:-1]
    if node is not None and node.type == "template_string" and "${" not in p.text(node):
        return p.text(node)[1:-1]
    return None


def imports(p: Parsed):
    """[(specifier, is_package)] for import ... from 'x', export ... from 'x', require('x'), import('x')."""
    out, stack = [], [p.root]
    while stack:
        node = stack.pop()
        spec = None
        if node.type in ("import_statement", "export_statement"):
            spec = _string_value(node.child_by_field_name("source"), p)
        elif node.type == "call_expression":
            fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if fn is not None and (p.text(fn) == "require" or fn.type == "import") and args is not None \
                    and args.named_children:
                spec = _string_value(args.named_children[0], p)
        if spec is not None:
            out.append((spec, not spec.startswith((".", "/"))))
        stack.extend(reversed(node.named_children))
    return out


def resolve_import(spec, importing_file, all_files):
    """The repo file a relative import names: ./x -> x.js, x.ts, x/index.js...; ./x.js may be x.ts."""
    if not spec.startswith((".", "/")):
        return None
    files = set(all_files)
    base = (Path(importing_file).parent / spec).as_posix()
    parts = []
    for seg in base.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg not in (".", ""):
            parts.append(seg)
    base = "/".join(parts)
    stem = base
    for ext in RESOLVE_EXTS:
        if base.endswith(ext):
            stem = base[:-len(ext)]
            break
    candidates = [base] + [stem + e for e in RESOLVE_EXTS] + [f"{base}/index{e}" for e in RESOLVE_EXTS]
    return next((c for c in candidates if c in files), None)


def enclosing_function(p: Parsed, line: int):
    """(start, end) lines of the innermost function around line, or None."""
    best, stack = None, [p.root]
    while stack:
        node = stack.pop()
        s, e = node.start_point[0] + 1, node.end_point[0] + 1
        if not s <= line <= e:
            continue
        if node.type in FUNCTION_NODES:
            best = (s, e)
        stack.extend(node.named_children)
    return best
