"""Static analysis for C and C++: untrusted input reaching dangerous calls, and memory misuse.

Taint works like the Python scanner (taint.py): walk each function's statements in order, track
which variables hold data from untrusted input, merge branches, give every function a summary
and iterate to a fixpoint so taint crosses helpers and files. C needs three extra ideas:

- Out-parameters. `fgets(buf, n, stdin)` taints `buf`; `strcpy(dst, src)` and `sprintf(dst, ...)`
  move taint into their first argument. Writes through `buf + n`, `&buf[i]` or casts land on `buf`.
- Numbers. `atoi(input)` is still attacker-controlled, but a number can't carry a shell command
  or a format string, so it only counts for sinks that take sizes (malloc).
- Constant conditions. `if (0)`, `if (GLOBAL_CONST_FALSE)` or `if (staticReturnsFalse())` never
  run their body, so code behind them can't cause a finding. Constants come from macros, const
  or never-assigned globals, and functions that only `return` a constant.

Memory checks need no input at all: use after free (CWE-416), double free (CWE-415) and freeing
with the wrong routine (CWE-762: free() on new, delete on new[]), within a function and through
summaries (a callee that frees or uses its parameter).

C++ adds constructor calls (including `std::ifstream f(path);`, which parses as a function
declaration), stream reads (`std::cin >> s`), methods that store arguments in their object
(`v.push_back(x)`), and member variables: a member written in one method (a constructor) and read
in another (a destructor) is tracked per class.

Known approximations: no pointer aliasing beyond simple copies, no path sensitivity beyond
constant conditions and bounds checks, macros are not expanded (only `#define A B` aliases and
integer constants are read), calls are matched by name.
"""
import copy
import re
from dataclasses import dataclass, field

from ..repo import cfamily
from . import crules as R
from .taint import Finding, SinkHit, Step, Taint, union

_TRANSPARENT = {"preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef"}
_LITERALS = {"string_literal", "concatenated_string", "raw_string_literal", "char_literal", "number_literal",
             "true", "false", "null", "nullptr", "system_lib_string"}
_FREE_LIKE = set(R.FREES)
_CONTAINER = re.compile(r"\b(vector|list|deque|map|multimap|unordered_map|set|multiset|unordered_set|array|queue|stack|"
                        r"forward_list|pair|tuple)\s*<")


def _strip_ns(name: str) -> str:
    if not name:
        return name
    name = name[2:] if name.startswith("::") else name
    return name[5:] if name.startswith("std::") else name


def _int(text):
    t = text.strip().rstrip("uUlL")
    try:
        return int(t, 0)
    except ValueError:
        return None


# ------------------------------------------------------------------------------- project model
@dataclass
class CFunction:
    file: str
    name: str                  # Class::method, or f
    short: str
    cls: str | None
    params: list
    node: object
    parsed: object
    kinds: list = field(default_factory=list)   # per parameter: ref | ptrptr | ptr | value


@dataclass
class CSummary:
    returns_from: set = field(default_factory=set)
    returns_source: object = None              # Taint, if the function returns untrusted data
    returns_alloc: str | None = None           # "malloc" | "new" | "new[]"
    sinks: list = field(default_factory=list)  # SinkHit, reached by a parameter
    out: dict = field(default_factory=dict)    # param i -> Taint written into what it points to
    frees: dict = field(default_factory=dict)  # param i -> (how, line, col)
    uses: dict = field(default_factory=dict)   # param i -> (line, col): dereferenced or passed on
    fields: list = field(default_factory=list)  # (param i, class, field): constructor-style stores
    returns_freed: tuple | None = None         # the function returns a pointer it freed
    out_mem: dict = field(default_factory=dict)  # ref / pointer-to-pointer param i -> its memory state at the end

    def signature(self):
        return (frozenset(self.returns_from), self.returns_source is not None, self.returns_alloc, self.returns_freed,
                frozenset((k, v[:2]) for k, v in self.out_mem.items()),
                frozenset((h.param, h.file, h.line, h.cwe) for h in self.sinks),
                frozenset((k, frozenset(v.labels)) for k, v in self.out.items()),
                frozenset(self.frees), frozenset(self.uses), frozenset(self.fields))


def _declarator_name(d, p):
    """The variable name inside a declarator: `*p`, `buf[100]`, `&r`, `x = 3`."""
    while d is not None and d.type not in ("identifier", "field_identifier", "qualified_identifier"):
        nxt = d.child_by_field_name("declarator")
        if nxt is None:
            named = [c for c in d.named_children if c.type not in ("type_qualifier",)]
            nxt = named[0] if named else None
        d = nxt
    return p.text(d) if d is not None else None


def _param_kinds(fd, p):
    out = []
    plist = fd.child_by_field_name("parameters") if fd is not None else None
    for c in (plist.named_children if plist is not None else []):
        if c.type in ("parameter_declaration", "optional_parameter_declaration"):
            d = c.child_by_field_name("declarator")
            if d is None and p.text(c).strip() == "void":
                continue
            text = p.text(d) if d is not None else ""
            depth = text.count("*") + text.count("[")
            out.append("ref" if "&" in text else "ptrptr" if depth >= 2 else "ptr" if depth else "value")
        elif c.type == "variadic_parameter":
            out.append("value")
    return out


def _params(fd, p):
    out = []
    plist = fd.child_by_field_name("parameters") if fd is not None else None
    for c in (plist.named_children if plist is not None else []):
        if c.type in ("parameter_declaration", "optional_parameter_declaration"):
            d = c.child_by_field_name("declarator")
            if d is None and p.text(c).strip() == "void":     # f(void): no parameters
                continue
            out.append(_declarator_name(d, p) if d is not None else None)
        elif c.type == "variadic_parameter":
            out.append("...")
    return out


class Project:
    """Every function, class member, macro alias and constant in a set of C/C++ files."""

    def __init__(self, parsed_files):
        self.files = parsed_files                      # [(relative path, Parsed)]
        self.functions = []
        self.aliases = {}                              # SYSTEM -> {"system"}
        self.constants = {}                            # name or name() -> int
        self.class_fields = {}                         # class -> {field}
        self.field_taint = {}                          # (class, field) -> Taint (with a source)
        self.global_taint = {}                         # global variable -> Taint (with a source)
        self.field_alloc = {}                          # (class, field) -> (allocation kind, line)
        self.field_freed = {}                          # (class, field) -> state: freed in a method, never reset
        self.global_mem = {}                           # global pointer -> memory state
        self.globals = set()
        assigned, initialized = set(), {}
        for path, p in parsed_files:
            self._collect(path, p, p.root, None, assigned, initialized)
        for name, value in initialized.items():         # an initialized global nobody assigns is a constant
            if name not in assigned:
                self.constants.setdefault(name, value)
        for f in self.functions:                        # int f() { return 1; }
            body = f.node.child_by_field_name("body")
            stmts = [s for s in (body.named_children if body is not None else []) if s.type != "comment"]
            if not f.params and len(stmts) == 1 and stmts[0].type == "return_statement":
                expr = stmts[0].named_children[0] if stmts[0].named_children else None
                v = self.fold(expr, f.parsed) if expr is not None else None
                if v is not None:
                    self.constants[f.short + "()"] = v
        self.by_short, self.by_name = {}, {}
        for f in self.functions:
            self.by_short.setdefault(f.short, []).append(f)
            self.by_name.setdefault(f.name, f)

    def _collect(self, path, p, node, cls, assigned, initialized):
        for c in node.named_children:
            t = c.type
            if t == "function_definition":
                fd = cfamily._function_declarator(c.child_by_field_name("declarator"))
                if fd is not None and fd.child_by_field_name("declarator") is not None:
                    name = "".join(p.text(fd.child_by_field_name("declarator")).split())
                    owner = cls
                    if "::" in name and owner is None:
                        owner = name.rsplit("::", 1)[0].split("::")[-1]
                    full = f"{cls}::{name}" if cls and "::" not in name else name
                    short = name.rsplit("::", 1)[-1]
                    self.functions.append(CFunction(path, full, short, owner, _params(fd, p), c, p, _param_kinds(fd, p)))
                    self._assignments(c, p, assigned)
            elif t in ("class_specifier", "struct_specifier", "union_specifier"):
                self._record(path, p, c, cls, assigned, initialized)
            elif t in ("declaration", "field_declaration", "type_definition"):
                ty = c.child_by_field_name("type")
                if ty is not None and ty.type in ("class_specifier", "struct_specifier", "union_specifier") \
                        and ty.child_by_field_name("body") is not None:
                    self._record(path, p, ty, cls, assigned, initialized)
                elif t == "declaration" and cls is None:
                    for d in c.children_by_field_name("declarator"):
                        name = _declarator_name(d, p)
                        if name:
                            self.globals.add(name)
                        if d.type == "init_declarator" and name:
                            v = self.fold(d.child_by_field_name("value"), p, constants_only=True)
                            if v is not None:
                                initialized[name] = v
            elif t == "template_declaration":
                self._collect(path, p, c, cls, assigned, initialized)
            elif t == "preproc_def":
                name, value = c.child_by_field_name("name"), c.child_by_field_name("value")
                if name is not None and value is not None:
                    v = p.text(value).strip()
                    if re.fullmatch(r"[A-Za-z_]\w*", v):
                        self.aliases.setdefault(p.text(name), set()).add(v)
                    elif (n := _int(v.strip("()"))) is not None:
                        self.constants.setdefault(p.text(name), n)
            elif t in ("namespace_definition", "linkage_specification"):
                body = c.child_by_field_name("body")
                if body is not None:
                    self._collect(path, p, body, cls, assigned, initialized)
            elif t in _TRANSPARENT or t == "declaration_list":
                self._collect(path, p, c, cls, assigned, initialized)

    def _record(self, path, p, node, cls, assigned, initialized):
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            return
        name = p.text(name_node).split("::")[-1]
        fields = self.class_fields.setdefault(name, set())
        for m in body.named_children:
            if m.type == "field_declaration":
                for d in m.children_by_field_name("declarator"):
                    if cfamily._function_declarator(d) is None:
                        n = _declarator_name(d, p)
                        if n:
                            fields.add(n)
        self._collect(path, p, body, name, assigned, initialized)

    @staticmethod
    def _assignments(fn, p, out):
        stack = [fn]
        while stack:
            n = stack.pop()
            if n.type in ("assignment_expression", "update_expression"):
                target = n.child_by_field_name("left") or n.child_by_field_name("argument")
                if target is not None and target.type == "identifier":
                    out.add(p.text(target))
            stack.extend(n.named_children)

    def resolve(self, name):
        """Names a call may really be, after `#define SYSTEM system` aliases."""
        out, todo, seen = set(), [name], set()
        while todo:
            n = todo.pop()
            if n in seen:
                continue
            seen.add(n)
            out.add(n)
            todo.extend(self.aliases.get(n, ()))
        return out

    def fold(self, e, p, constants_only=False):
        """The integer value of a constant condition, or None if it depends on run time."""
        if e is None:
            return None
        t = e.type
        if t == "number_literal":
            return _int(p.text(e))
        if t == "true":
            return 1
        if t in ("false", "null", "nullptr"):
            return 0
        if t in ("parenthesized_expression", "condition_clause"):
            kids = [c for c in e.named_children if c.type != "comment"]
            return self.fold(kids[-1], p, constants_only) if kids else None
        if t == "identifier" and not constants_only:
            return self.constants.get(p.text(e))
        if t == "call_expression" and not constants_only:
            f, args = e.child_by_field_name("function"), e.child_by_field_name("arguments")
            if f is not None and args is not None and not args.named_children:
                return self.constants.get(_strip_ns(p.text(f)).split("::")[-1] + "()")
            return None
        if t == "unary_expression":
            op, arg = p.text(e)[:1], e.child_by_field_name("argument")
            v = self.fold(arg, p, constants_only)
            if v is None:
                return None
            return int(not v) if op == "!" else -v if op == "-" else v if op == "+" else None
        if t == "binary_expression":
            op = p.text(e.child_by_field_name("operator")) if e.child_by_field_name("operator") is not None else None
            a = self.fold(e.child_by_field_name("left"), p, constants_only)
            b = self.fold(e.child_by_field_name("right"), p, constants_only)
            if op == "&&" and (a == 0 or b == 0):
                return 0
            if op == "||" and (a not in (None, 0) or b not in (None, 0)):
                return 1
            if a is None or b is None:
                return None
            ops = {"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b,
                   "&&": bool(a and b), "||": bool(a or b), "+": a + b, "-": a - b, "*": a * b}
            v = ops.get(op)
            return int(v) if isinstance(v, bool) else v
        return None


# ------------------------------------------------------------------------------- one function
class Analysis:
    def __init__(self, proj: Project, fn: CFunction, summaries):
        self.proj, self.fn, self.p, self.summaries = proj, fn, fn.parsed, summaries
        self.file = fn.file
        self.env, self.mem, self.types, self.fptr = {}, {}, {}, {}
        self.refs, self.pts, self.origin, self.dyn = {}, {}, {}, {}   # T &r = x; p = &x; q = param; b = Derived()
        self.stars = {n: 2 for n, k in zip(fn.params, fn.kinds) if n and k == "ptrptr"}   # pointer-to-pointer variables
        fd = cfamily._function_declarator(fn.node.child_by_field_name("declarator"))
        plist = fd.child_by_field_name("parameters") if fd is not None else None
        for c, pname in zip([c for c in (plist.named_children if plist is not None else [])
                             if c.type in ("parameter_declaration", "optional_parameter_declaration")
                             and self.p.text(c).strip() != "void"], fn.params):
            ty = c.child_by_field_name("type")
            if pname and ty is not None:
                self.types[pname] = self.p.text(ty)
        self.locals = set(x for x in fn.params if x)
        self.hits, self.direct, self.returns = [], [], []
        self.returns_alloc = None
        self.returns_freed = None
        self.dead = None
        self.param_frees, self.param_uses, self.field_stores = {}, {}, []
        for i, name in enumerate(fn.params):
            if not name or name == "...":
                continue
            labels = {f"p{i}"}
            note = f"parameter {name}"
            if i >= 1 and name in ("argv", "envp") and (fn.short == "main" or "argc" in fn.params):
                labels.add("source")
                note = f"untrusted input: command-line {name}"
            self.env[name] = Taint(frozenset(labels), (Step(self.file, self.line(fn.node), note),))

    # -- helpers
    def line(self, n):
        return n.start_point[0] + 1

    def text(self, n):
        return self.p.text(n)

    def source(self, n, what):
        return Taint(frozenset({"source"}), (Step(self.file, self.line(n), f"untrusted input: {what}"),))

    def finding(self, cwe, title, n, sink, path, file=None, line=None, col=None, function=None):
        line = line or self.line(n)
        self.direct.append(Finding(cwe, title, file or self.file, line, col if col is not None else n.start_point[1],
                                   function or self.fn.name, sink, list(path)))

    def key(self, e):
        """The variable an lvalue names: x, obj.f / obj->f, this->f; buffers through x + n, &x[i], casts."""
        while e is not None:
            t = e.type
            if t == "identifier":
                return self._deref(self.text(e))
            if t == "pointer_expression" and self.text(e).lstrip().startswith("*"):
                arg = e.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier" and self.text(arg) in self.pts:
                    return self.pts[self.text(arg)]                 # *p where p = &x
            if t == "pointer_expression" and self.text(e).lstrip().startswith("&"):
                arg = e.child_by_field_name("argument")
                if arg is not None and arg.type == "identifier" and self.text(arg) in self.pts:
                    pass
            if t == "field_expression":
                base = e.child_by_field_name("argument")
                fld = self.text(e.child_by_field_name("field"))
                if base is not None and base.type == "this":
                    return f"this.{fld}"
                b = self.key(base)
                return f"{b}.{fld}" if b else None
            if t in ("parenthesized_expression", "cast_expression", "pointer_expression", "subscript_expression"):
                e = e.child_by_field_name("value") if t == "cast_expression" else \
                    e.child_by_field_name("argument") if t in ("pointer_expression", "subscript_expression") else \
                    (e.named_children[-1] if e.named_children else None)
                continue
            if t == "binary_expression" and self.text(e.child_by_field_name("operator")) in ("+", "-"):
                left = e.child_by_field_name("left")
                if self.key(left) is not None:
                    e = left
                    continue
                e = e.child_by_field_name("right")
                continue
            if t == "qualified_identifier":
                return self.text(e)
            return None
        return None

    def _field_of(self, name):
        """(class, field) if name is a member of the method's class and not a local."""
        cls = self.fn.cls
        if name.startswith("this."):
            name = name[5:]
        elif name in self.locals:
            return None
        if cls and name in self.proj.class_fields.get(cls, ()):
            return cls, name
        return None

    def _deref(self, name):
        seen = set()
        while name in self.refs and name not in seen:
            seen.add(name)
            name = self.refs[name]
        return name

    def read(self, name):
        name = self._deref(name)
        if name in self.env:
            return self.env[name]
        fld = self._field_of(name)
        if fld is not None:
            return self.proj.field_taint.get(fld)
        if "." in name:
            return self.read(name.split(".")[0])          # a field of a tainted struct
        if name not in self.locals and name in self.proj.globals:
            return self.proj.global_taint.get(name)
        return None

    def write(self, name, t, n, note=None, weak=False):
        if name is None:
            return
        name = self._deref(name)
        fld = self._field_of(name)
        if fld is not None:
            if t is not None:
                for lbl in t.labels:
                    if lbl.startswith("p"):
                        self.field_stores.append((int(lbl[1:]), *fld))
                if "source" in t.labels:
                    self.proj.field_taint[fld] = union(self.proj.field_taint.get(fld),
                                                       t.extend(self.file, self.line(n), f"stored in member {fld[1]}"))
            return
        if name not in self.locals and name in self.proj.globals and "." not in name:
            if t is not None and "source" in t.labels:
                self.proj.global_taint[name] = union(self.proj.global_taint.get(name),
                                                     t.extend(self.file, self.line(n), f"stored in global {name}"))
            return
        if t is not None:
            self.env[name] = t.extend(self.file, self.line(n), note or f"assigned to {name}")
            if "." in name:                                  # a struct holding untrusted data is untrusted
                base = name.split(".")[0]
                self.env[base] = union(self.env.get(base), self.env[name])
        elif not weak:
            self.env.pop(name, None)

    def taint_into(self, arg, t, n, note):
        """Data written through a pointer argument (out-parameters and copies)."""
        k = self.key(arg)
        if k and t is not None:
            self.write(k, union(self.read(k), t), n, note)
            for i, pname in enumerate(self.fn.params):
                if pname == k.split(".")[0]:
                    self.out_param(i, self.read(k))

    def out_param(self, i, t):
        self.out_writes = getattr(self, "out_writes", {})
        if t is not None:
            self.out_writes[i] = union(self.out_writes.get(i), t)

    # -- memory state
    def freed(self, k):
        s = self.mem.get(k)
        return s if s and s[0] == "freed" else None

    def holds_pointers(self, name):
        """A container or an array of pointers: its elements are pointers, so reading or writing an
        element doesn't touch the memory those pointers point to."""
        return self.stars.get(name, 0) >= 2 or bool(_CONTAINER.search(self.types.get(name, "")))

    def param_index(self, base):
        for i, pname in enumerate(self.fn.params):
            if pname == base:
                return i
        return self.origin.get(base)

    def use(self, k, n, how):
        """k is read through (dereferenced or passed on): use after free?"""
        if not k:
            return
        base = k.split(".")[0]
        i = self.param_index(base)
        if i is not None and i not in self.param_uses:
            self.param_uses[i] = (self.line(n), n.start_point[1])
        s = self.freed(base)
        if s:
            self.finding("CWE-416", "Use after free", n, how,
                         [Step(self.file, s[2], f"{base} freed with {s[1]}"), Step(self.file, self.line(n), f"{base} used: {how}")])

    def release(self, k, how, n):
        if not k:
            return
        base = k if k.startswith("this.") else k.split(".")[0]
        s = self.mem.get(base)
        fld = self._field_of(base)
        if s is None and fld is not None and fld in self.proj.field_freed \
                and self.proj.field_freed[fld][3] != self.fn.name:                # freed in another method
            s = self.proj.field_freed[fld][:3]
        if s is None and fld is not None and fld in self.proj.field_alloc:   # allocated in another method
            kind, line = self.proj.field_alloc[fld]
            s = ("alloc", kind, line)
        if s and s[0] == "freed":
            self.finding("CWE-415", "Double free", n, how,
                         [Step(self.file, s[2], f"{base} freed with {s[1]}"), Step(self.file, self.line(n), f"freed again with {how}")])
        elif s and s[0] == "alloc" and R.RIGHT_RELEASE.get(s[1]) not in (None, how):
            self.finding("CWE-762", "Mismatched memory management routines", n, how,
                         [Step(self.file, s[2], f"{base} allocated with {s[1]}"),
                          Step(self.file, self.line(n), f"released with {how}; needs {R.RIGHT_RELEASE[s[1]]}")])
        i = self.param_index(base)
        if i is not None:
            self.param_frees.setdefault(i, (how, self.line(n), n.start_point[1]))
        self.mem[base] = ("freed", how, self.line(n))

    # -- statements
    def run(self):
        body = self.fn.node.child_by_field_name("body")
        if body is not None:
            self.stmt(body)
        self.out_mem = {i: self.mem[pname] for i, pname in enumerate(self.fn.params)
                        if pname in self.mem and i < len(self.fn.kinds) and self.fn.kinds[i] in ("ref", "ptrptr")}
        for k, st in self.mem.items():                     # a member left freed (not reset) by this method
            fld = self._field_of(k)
            if fld is None:
                continue
            if st[0] == "freed":
                self.proj.field_freed.setdefault(fld, (st[0], st[1], st[2], self.fn.name))
            elif self.proj.field_freed.get(fld, (None,) * 4)[3] == self.fn.name:
                del self.proj.field_freed[fld]
        return self

    def snapshot(self):
        return dict(self.env), dict(self.mem)

    def restore(self, snap):
        self.env, self.mem = dict(snap[0]), dict(snap[1])

    def branch(self, *alternatives):
        """Run each alternative from the same starting state and merge: tainted or freed on SOME path.
        A path that returns (or calls exit) doesn't reach the code after the branch, so it isn't merged."""
        start = self.snapshot()
        envs, mems, ended = [], [], 0
        for alt in alternatives:
            self.restore(start)
            self.dead = None
            if alt is not None:
                alt()
            if self.dead == "return":
                ended += 1
                continue
            envs.append(self.env)
            mems.append(self.mem)
        self.dead = "return" if ended and not envs else None
        if not envs:
            self.restore(start)
            return
        env, mem = {}, {}
        for e in envs:
            for k, v in e.items():
                env[k] = union(env.get(k), v)
        for m in mems:
            for k, v in m.items():
                if k not in mem or v[0] == "freed":
                    mem[k] = v
        self.env, self.mem = env, mem

    def _cond_child(self, s):
        c = s.child_by_field_name("condition")
        if c is not None and c.type == "condition_clause":
            v = c.child_by_field_name("value")
            return v if v is not None else (c.named_children[-1] if c.named_children else None)
        return c

    def _bounded(self, cond):
        """Variables compared with <, <=, > or >= in a condition: a bounds check."""
        out, stack = set(), [cond] if cond is not None else []
        while stack:
            n = stack.pop()
            if n.type == "binary_expression":
                op = n.child_by_field_name("operator")
                if op is not None and self.text(op) in ("<", "<=", ">", ">="):
                    for side in (n.child_by_field_name("left"), n.child_by_field_name("right")):
                        k = self.key(side) if side is not None else None
                        if k:
                            out.add(k)
            stack.extend(n.named_children)
        return out

    def _guard(self, names):
        """Inside `if (n < 10)`: n is checked, so it no longer counts as an untrusted size or index."""
        for k in names:
            t = self.env.get(k)
            if t is not None and "num" in t.labels:
                self.env[k] = Taint(t.labels - {"source"}, t.path)

    def stmt(self, s):
        if s is None:
            return
        t = s.type
        if t in ("compound_statement",) or t in _TRANSPARENT or t == "translation_unit":
            self.block(s.named_children)
        elif t == "declaration":
            self.declaration(s)
        elif t == "expression_statement":
            for c in s.named_children:
                self.expr(c)
        elif t == "if_statement":
            cond = self._cond_child(s)
            self.expr(cond)
            then, alt = s.child_by_field_name("consequence"), s.child_by_field_name("alternative")
            if alt is not None and alt.type == "else_clause":
                alt = alt.named_children[0] if alt.named_children else None
            v = self.proj.fold(cond, self.p)
            if v is not None:                                  # if (0) / if (GLOBAL_CONST_TRUE): one side only
                self.stmt(then if v else alt)
                return
            checked = self._bounded(cond)

            def then_branch():
                self._guard(checked)
                self.stmt(then)
            self.branch(then_branch, (lambda: self.stmt(alt)) if alt is not None else None)
        elif t in ("while_statement", "do_statement"):
            cond = self._cond_child(s)
            v = self.proj.fold(cond, self.p)
            self.expr(cond)
            body = s.child_by_field_name("body")
            if v == 0 and t == "while_statement":
                return
            self.loop(body, once=v == 0)
        elif t == "for_statement":
            init = s.child_by_field_name("initializer")
            if init is not None:
                (self.declaration(init) if init.type == "declaration" else self.expr(init))
            cond = s.child_by_field_name("condition")
            if self.proj.fold(cond, self.p) == 0:
                return
            self.loop(s.child_by_field_name("body"), once=self._single_iteration(init, cond))
            self.expr(s.child_by_field_name("update"))
        elif t == "for_range_loop":
            right = s.child_by_field_name("right")
            tr = self.expr(right)
            d = s.child_by_field_name("declarator")
            name = _declarator_name(d, self.p) if d is not None else None
            if name:
                self.locals.add(name)
                self.write(name, tr, s)
            self.loop(s.child_by_field_name("body"))
        elif t == "switch_statement":
            self.switch(s)
        elif t == "return_statement":
            if s.named_children:
                e = s.named_children[0]
                r = self.expr(e)
                if r is not None:
                    self.returns.append(r.extend(self.file, self.line(s), "returned"))
                k = self.key(e)
                if k and self.mem.get(k, ("",))[0] == "freed":
                    self.returns_freed = self.mem[k]
                if k and self.mem.get(k, ("",))[0] == "alloc":
                    self.returns_alloc = self.mem[k][1]
                elif e.type == "new_expression":
                    self.returns_alloc = self._new_kind(e)
            self.dead = "return"
        elif t == "labeled_statement":
            self.block(s.named_children[1:])
        elif t == "try_statement":
            body = s.child_by_field_name("body")
            handlers = [c for c in s.named_children if c.type == "catch_clause"]
            self.branch(lambda: self.stmt(body), *[(lambda h=h: self.stmt(h.child_by_field_name("body"))) for h in handlers])
        elif t in ("throw_statement",):
            for c in s.named_children:
                self.expr(c)
            self.dead = "return"
        elif t in ("break_statement", "continue_statement"):
            self.dead = "break"
        elif t in ("goto_statement", "comment"):
            pass
        elif t in ("function_definition", "class_specifier", "struct_specifier"):
            pass
        else:
            for c in s.named_children:
                self.expr(c)

    def block(self, stmts):
        for c in stmts:
            if self.dead:                                  # after return / break: unreachable
                break
            self.stmt(c)

    @staticmethod
    def _has_exit(body):
        """A loop body that ends with an unconditional break/return runs once."""
        if body is None:
            return True
        kids = [c for c in body.named_children if c.type != "comment"] if body.type == "compound_statement" else [body]
        return bool(kids) and kids[-1].type in ("break_statement", "return_statement")

    def _single_iteration(self, init, cond):
        if init is None or cond is None or cond.type != "binary_expression":
            return False
        op = cond.child_by_field_name("operator")
        start = None
        for n in ([init] + list(init.named_children)):
            if n.type in ("init_declarator", "assignment_expression"):
                v = n.child_by_field_name("value") or n.child_by_field_name("right")
                start = self.proj.fold(v, self.p)
        end = self.proj.fold(cond.child_by_field_name("right"), self.p)
        return op is not None and self.text(op) == "<" and start is not None and end is not None and end - start == 1

    def loop(self, body, once=False):
        def twice():
            self.stmt(body)
            if self.dead == "break":
                self.dead = None
            self.stmt(body)
        if once:
            self.stmt(body)
        elif self._has_exit(body):
            self.branch(lambda: self.stmt(body), None)
        else:
            self.branch(twice, None)                       # values flowing around the loop
        if self.dead == "break":
            self.dead = None

    def switch(self, s):
        cond = self._cond_child(s)
        self.expr(cond)
        body = s.child_by_field_name("body")
        cases = [c for c in (body.named_children if body is not None else []) if c.type == "case_statement"]
        v = self.proj.fold(cond, self.p)

        def run_from(i):
            for c in cases[i:]:
                stop = False
                for st in c.named_children:
                    if c.child_by_field_name("value") is not None and st == c.child_by_field_name("value"):
                        continue
                    if st.type == "break_statement":
                        stop = True
                        break
                    self.stmt(st)
                if stop:
                    return
        def run_case(i):
            run_from(i)
            if self.dead == "break":
                self.dead = None
        if v is not None:
            values = [self.proj.fold(c.child_by_field_name("value"), self.p) for c in cases]
            idx = next((i for i, cv in enumerate(values) if cv == v), None)
            if idx is None:
                idx = next((i for i, c in enumerate(cases) if c.child_by_field_name("value") is None), None)
            if idx is not None:
                run_case(idx)
            return
        self.branch(*[(lambda i=i: run_case(i)) for i in range(len(cases))], None)

    def declaration(self, d):
        ty = d.child_by_field_name("type")
        tytext = self.text(ty) if ty is not None else ""
        for decl in d.children_by_field_name("declarator"):
            name = _declarator_name(decl, self.p)
            if not name:
                continue
            if decl.type == "init_declarator":
                value = decl.child_by_field_name("value")
                inner = decl.child_by_field_name("declarator")
                if value is not None and value.type == "argument_list":        # T x(a, b);
                    self._fresh(name, tytext)
                    self.construct(tytext, name, list(value.named_children), d)
                    continue
                t = self.expr(value)
                before = self._mem_of(value)
                vkey = self._value_key(value)
                self._fresh(name, tytext)
                if inner is not None and self.text(inner).count("*") + self.text(inner).count("[") >= 2:
                    self.stars[name] = 2
                if inner is not None and "&" in self.text(inner) and "&&" not in self.text(inner) and vkey:
                    self.refs[name] = vkey                                     # T &r = x: r is x
                    continue
                self.write(name, t, d)
                self._track_alloc(name, value, d, before)
                self._aliases(name, value, vkey)
                if value is not None and value.type in ("pointer_expression", "identifier"):
                    target = value.child_by_field_name("argument") if value.type == "pointer_expression" else value
                    if target is not None and target.type == "identifier" and self.text(target) in self.proj.by_short:
                        self.fptr[name] = self.text(target)
                continue
            self._fresh(name, tytext)
            if self.text(decl).count("*") + self.text(decl).count("[") >= 2:
                self.stars[name] = 2                                        # char *arr[5]: an array of pointers
            if cfamily._function_declarator(decl) is not None and self.fn is not None:
                fd = cfamily._function_declarator(decl)                       # std::ifstream f(path);
                plist = fd.child_by_field_name("parameters")
                args = []
                for c in (plist.named_children if plist is not None else []):
                    if c.type == "parameter_declaration" and c.child_by_field_name("declarator") is None:
                        args.append(c.child_by_field_name("type"))
                    else:
                        args = None
                        break
                if args is not None:
                    self.construct(tytext, name, args, d)
            elif decl.type == "array_declarator":
                pass

    def _fresh(self, name, tytext):
        self.locals.add(name)
        self.types[name] = tytext
        for table in (self.env, self.mem, self.refs, self.pts, self.origin, self.dyn, self.stars):
            table.pop(name, None)

    def _aliases(self, name, value, vkey):
        """Pointer, parameter-origin and dynamic-class facts for `name = value`."""
        v = value
        while v is not None and v.type in ("cast_expression", "parenthesized_expression"):
            v = v.child_by_field_name("value") if v.type == "cast_expression" else (v.named_children[-1] if v.named_children else None)
        if v is None:
            return
        if v.type == "pointer_expression" and self.text(v).lstrip().startswith("&"):
            arg = v.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                self.pts[name] = self._deref(self.text(arg))                   # p = &x
        elif v.type == "identifier" and self.text(v) in self.pts:
            self.pts[name] = self.pts[self.text(v)]
        if vkey:
            i = self.param_index(vkey.split(".")[0])
            if i is not None:
                self.origin[name] = i                                          # data = *dataPtr (a parameter)
        cls = None
        if v.type == "new_expression":
            ty = v.child_by_field_name("type")
            cls = _strip_ns(self.text(ty)).split("::")[-1] if ty is not None else None
        elif v.type == "call_expression":
            fname = _strip_ns(self.text(v.child_by_field_name("function")) or "").split("::")[-1]
            cls = fname if fname in self.proj.class_fields else None
        if cls:
            self.dyn[name] = cls                                               # Base &b = Derived();

    def _value_key(self, value):
        """The variable a value comes from, also through an accessor: list.back() -> list."""
        if value is not None and value.type == "call_expression":
            f = value.child_by_field_name("function")
            if f is not None and f.type == "field_expression" and self.text(f.child_by_field_name("field")) in R.ACCESSORS:
                return self.key(f.child_by_field_name("argument"))
            return None
        return self.key(value) if value is not None else None

    def _mem_of(self, value):
        """Memory state carried by an expression: a variable, a struct field, an array element, an
        element taken out of a container (v.back(), m.at(k)), or a global."""
        if value is not None and value.type == "call_expression":
            f = value.child_by_field_name("function")
            if f is not None and f.type == "field_expression" and self.text(f.child_by_field_name("field")) in R.ACCESSORS:
                return self._mem_of(f.child_by_field_name("argument"))
            return None
        k = self.key(value) if value is not None else None
        if not k:
            return None
        k = self._deref(k)
        base = k.split(".")[0]
        op = value.child_by_field_name("operator") if value.type == "field_expression" else None
        through_pointer = op is not None and self.text(op) == "->"
        # p->next read from a freed p is a use (reported where it happens), but the pointer it loads is
        # another block, so only a struct held by value (s.f, a union member) shares the base's state.
        st = self.mem.get(k) or (None if through_pointer else self.mem.get(base))
        if st is None and base not in self.locals and base in self.proj.globals:
            st = self.proj.global_mem.get(base)
        return st

    def construct(self, tytext, name, args, n):
        """A constructor call: `T x(args)`. Streams open a path; other classes get a summary lookup."""
        ts = [self.expr(a) for a in args]
        base = _strip_ns(tytext.replace("const", "").strip()).split("<")[0].split("::")[-1]
        if base in R.STREAM_TYPES and ts:
            self.check(("CWE-22", "Path traversal", [0], "str"), f"{base}()", ts, n)
        if base in R.STREAM_TYPES or base in ("string", "wstring", "stringstream", "istringstream", "ostringstream"):
            self.write(name, union(*ts), n)
            return
        self.apply_summary(base, None, args, ts, n, receiver=name)
        self.write(name, union(*ts), n, weak=True)

    def _new_kind(self, e):
        return "new[]" if any(c.type == "new_declarator" for c in e.named_children) else "new"

    def _track_alloc(self, name, value, n, before=None):
        self._track_alloc_inner(name, value, n, before)
        fld = self._field_of(name)
        st = self.mem.get(name)
        if fld is not None and st and st[0] == "alloc":
            self.proj.field_alloc[fld] = (st[1], st[2])

    def _track_alloc_inner(self, name, value, n, before=None):
        v = value
        while v is not None and v.type in ("cast_expression", "parenthesized_expression"):
            v = v.child_by_field_name("value") if v.type == "cast_expression" else (v.named_children[-1] if v.named_children else None)
        if v is None:
            return
        if v.type == "new_expression":
            self.mem[name] = ("alloc", self._new_kind(v), self.line(n))
        elif v.type == "call_expression":
            fname = self.callee_name(v)
            names = self.proj.resolve(fname) if fname else set()
            kind = next((R.ALLOCATORS[x] for x in names if x in R.ALLOCATORS), None)
            if kind is None:
                for x in names:
                    s = self.summaries.get(x.split("::")[-1])
                    if s is not None and s.returns_freed:
                        self.mem[name] = ("freed", s.returns_freed[1], self.line(n))
                        return
                    if s is not None and s.returns_alloc:
                        kind = s.returns_alloc
            if kind:
                self.mem[name] = ("alloc", kind, self.line(n))
            elif name in self.mem:
                self.mem.pop(name, None)
        elif before is not None or (self._mem_of(v) is not None):
            self.mem[name] = before or self._mem_of(v)             # q = p, q = s.f, q = arr[i]: same block
        elif v.type in _LITERALS or v.type in ("identifier", "field_expression"):
            self.mem.pop(name, None)                                # n = n->next: another block

    # -- expressions
    def callee_name(self, call):
        f = call.child_by_field_name("function")
        if f is None:
            return None
        if f.type == "field_expression":
            return self.text(f.child_by_field_name("field"))
        if f.type == "template_function":
            f = f.child_by_field_name("name") or f
        if f.type == "parenthesized_expression" and f.named_children:
            inner = f.named_children[-1]
            if inner.type == "pointer_expression":
                inner = inner.child_by_field_name("argument")
            f = inner
        name = _strip_ns(self.text(f))
        return self.fptr.get(name, name)

    def expr(self, e):
        if e is None:
            return None
        t = e.type
        if t in _LITERALS or t in ("sizeof_expression", "alignof_expression", "lambda_expression", "this"):
            return None
        if t in ("identifier", "type_identifier"):        # type_identifier: `T x(arg);` parses arg as a type
            name = self.text(e)
            r = self.read(name)
            if r is None and name not in self.locals and name in self.proj.aliases:   # #define ARG data
                for alias in self.proj.resolve(name) - {name}:
                    r = union(r, self.read(alias))
            return r
        if t == "qualified_identifier":
            return self.read(self.text(e))
        if t == "field_expression":
            k = self.key(e)
            arrow = any(c.type == "->" for c in e.children)
            if arrow:
                self.use(self.key(e.child_by_field_name("argument")), e, "->")
            if k:
                r = self.read(k)
                return r if r is not None else self.expr(e.child_by_field_name("argument"))
            return self.expr(e.child_by_field_name("argument"))
        if t == "subscript_expression":
            base = e.child_by_field_name("argument")
            idx = e.child_by_field_name("index") or next((c for c in e.named_children if c != base), None)
            self.expr(idx)
            if not (base is not None and base.type == "identifier" and self.holds_pointers(self.text(base))):
                self.use(self.key(base), e, "[]")             # arr[i] of an array of pointers reads a pointer
            return self.expr(base)
        if t == "pointer_expression":
            arg = e.child_by_field_name("argument")
            if self.text(e).lstrip().startswith("*"):
                if arg is not None and arg.type == "identifier" and self.text(arg) in self.pts:
                    target = self.pts[self.text(arg)]
                    return self.read(target)
                if not (arg is not None and arg.type == "identifier" and self.stars.get(self.text(arg), 0) >= 2):
                    self.use(self.key(arg), e, "*")                 # *pp only reads the inner pointer
            return self.expr(arg)
        if t == "call_expression":
            return self.call(e)
        if t == "assignment_expression":
            left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
            op = self.text(e.child_by_field_name("operator")) if e.child_by_field_name("operator") is not None else "="
            r = self.expr(right)
            k = self.key(left)
            before = self._mem_of(right)
            if left is not None and left.type in ("subscript_expression", "pointer_expression"):
                self.expr(left.child_by_field_name("index") or left.child_by_field_name("argument"))
                if left.type == "subscript_expression":
                    self.check_index(left, e)
                self.taint_into(left, r, e, f"stored in {k}")
                if (left.type == "subscript_expression" and not (k and self.holds_pointers(k.split(".")[0]))) \
                        or (left.type == "pointer_expression" and k not in self.pts.values() and self.stars.get(k, 0) < 2):
                    self.use(k, e, "write")
                if k and (before is not None or (left.type == "pointer_expression" and right is not None)):
                    self._track_alloc(k, right, e, before)                     # arr[i] = p, *pp = malloc(...)
                return r
            if op == "=":
                self.write(k, r, e)
                if k:
                    self._track_alloc(k, right, e, before)
                    if "." in k and self.mem.get(k):
                        self.mem[k.split(".")[0]] = self.mem[k]                # s.f = p: s holds the block
                    if k not in self.locals and k in self.proj.globals and self.mem.get(k):
                        self.proj.global_mem[k] = self.mem[k]                  # badData = data (a global)
                    for table in (self.pts, self.origin):
                        table.pop(k, None)
                    self._aliases(k, right, self.key(right) if right is not None else None)
                    if right is not None and right.type in ("identifier", "pointer_expression"):
                        target = right.child_by_field_name("argument") if right.type == "pointer_expression" else right
                        if target is not None and target.type == "identifier" and self.text(target) in self.proj.by_short:
                            self.fptr[k] = self.text(target)
            else:
                self.write(k, union(self.read(k) if k else None, r), e, weak=True)
            return r
        if t == "update_expression":
            return self.expr(e.child_by_field_name("argument"))
        if t == "binary_expression":
            op = e.child_by_field_name("operator")
            opt = self.text(op) if op is not None else ""
            left, right = e.child_by_field_name("left"), e.child_by_field_name("right")
            if opt == ">>" and self._is_input_stream(left):         # std::cin >> a >> b
                for target in self._chain(right):
                    self.taint_into(target, self.source(e, "std::cin"), e, "read from std::cin")
                return None
            if opt == "<<":
                a, b = self.expr(left), self.expr(right)
                k = self._stream_base(left)
                if k and b is not None:                              # ss << x: x goes into ss
                    self.write(k, union(self.read(k), b), e)
                return union(a, b)
            a, b = self.expr(left), self.expr(right)
            if opt in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
                return None
            r = union(a, b)
            if r is not None and opt in ("*", "/", "%", "-", "&", "|", "^") and all(
                    x is None or "num" in x.labels for x in (a, b)):
                r = Taint(r.labels | {"num"}, r.path)
            return r
        if t == "cast_expression":
            return self.expr(e.child_by_field_name("value"))
        if t == "new_expression":
            for c in e.named_children:
                if c.type == "new_declarator":
                    n = c.child_by_field_name("length") or (c.named_children[0] if c.named_children else None)
                    nt = self.expr(n)
                    if nt is not None:
                        self.check(R.SINKS["malloc"][:2] + ([0], "any"), "new[]", [nt], e)
                elif c.type == "argument_list":
                    ts = [self.expr(a) for a in c.named_children]
                    ty = e.child_by_field_name("type")
                    if ty is not None:
                        self.apply_summary(_strip_ns(self.text(ty)).split("::")[-1], None, list(c.named_children), ts, e)
            return None
        if t == "delete_expression":
            arg = e.named_children[-1] if e.named_children else None
            how = "delete[]" if "[" in self.text(e).split(self.text(arg))[0] else "delete"
            self.release(self.key(arg), how, e)
            return None
        if t == "conditional_expression":
            self.expr(e.child_by_field_name("condition"))
            return union(self.expr(e.child_by_field_name("consequence")), self.expr(e.child_by_field_name("alternative")))
        if t in ("parenthesized_expression", "comma_expression", "initializer_list", "argument_list",
                 "compound_literal_expression", "unary_expression", "condition_clause", "init_statement",
                 "initializer_pair", "subscript_argument_list", "template_argument_list"):
            r = None
            for c in e.named_children:
                r = union(r, self.expr(c))
            if t == "unary_expression" and r is not None:
                r = Taint(r.labels | {"num"}, r.path)
            return r
        return None

    def _is_input_stream(self, e):
        while e is not None and e.type == "binary_expression":
            e = e.child_by_field_name("left")
        if e is None:
            return False
        name = _strip_ns(self.text(e))
        ty = _strip_ns(self.types.get(name, "")).split("<")[0]
        return name in R.STREAM_INPUTS or ty in ("ifstream", "wifstream", "fstream", "istringstream")

    def _chain(self, e):
        out = []
        while e is not None and e.type == "binary_expression" and self.text(e.child_by_field_name("operator")) == ">>":
            out.append(e.child_by_field_name("right"))
            e = e.child_by_field_name("left")
        return [e] + out[::-1] if e is not None else out

    def _stream_base(self, e):
        while e is not None and e.type == "binary_expression":
            e = e.child_by_field_name("left")
        return self.key(e) if e is not None else None

    def check_index(self, sub, n):
        idx = sub.child_by_field_name("index") or next((c for c in sub.named_children if c != sub.child_by_field_name("argument")), None)
        t = self.expr(idx)
        if t is not None:
            self.check(("CWE-129", "Array index from untrusted input without a bounds check", [0], "any"), "[] write", [t], n)

    def check(self, spec, sink, ts, n, positions_override=None):
        cwe, title, positions, kind = spec
        if positions == "0+" or isinstance(positions, str):
            start = int(positions[:-1])
            chosen = ts[start:]
        else:
            chosen = [ts[i] for i in positions if i < len(ts)]
        if kind == "str":
            chosen = [x for x in chosen if x is not None and "num" not in x.labels]
        t = union(*chosen)
        if t is not None:
            self.hits.append((t, cwe, title, sink, self.line(n), n.start_point[1], self.file, self.fn.name))

    def call(self, c):
        name = self.callee_name(c)
        fnode = c.child_by_field_name("function")
        args_node = c.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node is not None else []
        args = [a for a in args if a.type != "comment"]
        recv_node = fnode.child_by_field_name("argument") if fnode is not None and fnode.type == "field_expression" else None
        recv = self.expr(recv_node) if recv_node is not None else None
        names = self.proj.resolve(name) if name else set()
        is_free = names & _FREE_LIKE
        summarized = any(n.split("::")[-1] in self.summaries for n in names) and not names & R.SANITIZERS
        storing = recv_node is not None and name in R.MUTATORS                  # v.push_back(p) copies the pointer
        ts = []
        for a in args:
            ts.append(self.expr(a))
            if not is_free and not storing and a.type in ("identifier", "cast_expression", "parenthesized_expression"):
                k = self.key(a) if a.type != "identifier" else self.text(a)
                if summarized:                       # judged where the callee uses it (apply_summary)
                    pass
                else:
                    self.use(k, a, f"passed to {name}()")
        if names & {"exit", "_exit", "_Exit", "abort", "quick_exit", "ExitProcess"}:
            self.dead = "return"

        if is_free:
            if args:
                self.release(self.key(args[0]), "free", c)
            return None
        for n in names:
            if n in R.ALWAYS:
                cwe, title = R.ALWAYS[n]
                self.finding(cwe, title, c, f"{n}()", [Step(self.file, self.line(c), f"{n}() reads input without a size limit")])
            if n in R.SCANF_FORMAT and len(args) > R.SCANF_FORMAT[n]:
                fmt = args[R.SCANF_FORMAT[n]]
                if fmt.type == "string_literal" and re.search(r"%(\[|s)", self.text(fmt)):
                    self.finding("CWE-120", "Buffer overflow: scanf %s without a width", c, f"{n}()",
                                 [Step(self.file, self.line(c), f"{n}({self.text(fmt)}) has no field width")])
            if n in R.SINKS:
                self.check(R.SINKS[n], f"{n}()", ts, c)
            if n in R.UNBOUNDED_FORMAT and R.UNBOUNDED_FORMAT[n] is not None:
                pos = R.UNBOUNDED_FORMAT[n]
                if len(args) > pos and args[pos].type == "string_literal" and re.search(r"%s", self.text(args[pos])):
                    self.check(("CWE-120", "Buffer overflow: unbounded copy of untrusted data", f"{pos + 1}+", "str"),
                               f"{n}()", ts, c)
        if recv_node is not None and name in R.METHOD_SINKS:
            self.check(R.METHOD_SINKS[name], f".{name}()", ts, c)
        if recv_node is not None and name == "open" and ts:                      # stream.open(path)
            ty = _strip_ns(self.types.get(self.key(recv_node) or "", "")).split("<")[0]
            if ty in R.STREAM_TYPES:
                self.check(("CWE-22", "Path traversal", [0], "str"), f"{ty}.open()", ts, c)

        # untrusted input
        for n in names:
            if n in R.RETURN_SOURCES:
                return self.source(c, f"{n}()")
            if n in R.OUT_SOURCES:
                spec = R.OUT_SOURCES[n]
                idxs = range(int(spec[:-1]), len(args)) if isinstance(spec, str) else spec
                fmt = None
                if n in R.SCANF_FORMAT and len(args) > R.SCANF_FORMAT[n] and args[R.SCANF_FORMAT[n]].type == "string_literal":
                    fmt = re.findall(r"%[\w.*\[\]^]+", self.text(args[R.SCANF_FORMAT[n]]))
                for j, i in enumerate(idxs):
                    if i < len(args):
                        src = self.source(c, f"{n}()")
                        if fmt and j < len(fmt) and fmt[j] in R.NUMERIC_FORMATS:
                            src = Taint(src.labels | {"num"}, src.path)
                        self.taint_into(args[i], src, c, f"written by {n}()")
                return None
            if n == "getline":
                qualified = fnode is not None and "std::" in self.text(fnode)
                pos = 1 if qualified or len(args) == 2 else 0
                if pos < len(args):
                    self.taint_into(args[pos], self.source(c, f"{'std::' if pos else ''}getline()"), c, "written by getline()")
                return None
            if n in R.PROPAGATORS:
                dst, src = R.PROPAGATORS[n]
                srcs = [ts[i] for i in (range(int(src[:-1]), len(ts)) if isinstance(src, str) else src) if i < len(ts)]
                dsts = range(int(dst[:-1]), len(args)) if isinstance(dst, str) else dst
                st = union(*srcs)
                for i in dsts:
                    if i < len(args):
                        self.taint_into(args[i], st, c, f"copied by {n}()")
                return st.extend(self.file, self.line(c), f"through {n}()") if st else None
            if n in R.NUMERIC:
                r = union(*ts)
                return Taint(r.labels | {"num"}, r.path).extend(self.file, self.line(c), f"converted by {n}()") if r else None
            if n in R.SANITIZERS:
                return None

        if recv_node is not None and name in R.MUTATORS:                          # v.push_back(x)
            k = self.key(recv_node)
            st = union(*ts)
            if k and st is not None:
                self.write(k, union(self.read(k), st), c, f"stored in {k} by {name}()")
            held = next((self._mem_of(a) for a in args if self._mem_of(a)), None)
            if k and held:
                self.mem[k.split(".")[0]] = held
            return None

        found = False
        ret = None
        recv_key = self.key(recv_node) if recv_node is not None else None
        exact = f"{self.dyn[recv_key]}::{name}" if recv_key in self.dyn else None
        if exact in self.summaries:                                             # b.action() on a Derived
            found = True
            ret = self.apply_summary(exact, recv_node, args, ts, c)
        for n in names if exact not in self.summaries else ():
            short = n.split("::")[-1]
            if short in self.summaries:
                found = True
                ret = union(ret, self.apply_summary(short, recv_node, args, ts, c))
        if found:
            if recv_node is not None and not (recv_node.type == "this"):
                ret = union(ret, recv)
            return ret.extend(self.file, self.line(c), f"returned by {name}()") if ret else None
        t = union(recv, *ts)                                                    # unknown call: data flows through
        return t.extend(self.file, self.line(c), f"through {name or 'call'}()") if t else None

    def _note_param(self, k, table, value):
        """Record that the parameter behind k is used or freed (for this function's summary)."""
        if not k:
            return
        i = self.param_index(k.split(".")[0])
        if i is not None and i not in table:
            table[i] = value

    def apply_summary(self, short, recv_node, args, ts, c, receiver=None):
        s = self.summaries.get(short)
        if s is None:
            return None
        line = self.line(c)
        for i, t in enumerate(ts):
            if i < len(args):
                k = self.key(args[i])
                st = self.freed(k.split(".")[0]) if k else None
                callee = self.proj.by_name.get(short) or (self.proj.by_short.get(short.split("::")[-1]) or [None])[0]
                cfile = callee.file if callee else self.file
                if k and i in s.uses:
                    self._note_param(k, self.param_uses, (line, c.start_point[1]))   # used through the callee
                if st and i in s.uses:
                    uline, _ = s.uses[i]
                    self.finding("CWE-416", "Use after free", c, f"{short}()",
                                 [Step(self.file, st[2], f"{k} freed with {st[1]}"),
                                  Step(self.file, line, f"passed to {short}()"), Step(cfile, uline, "used there")])
                if k and i in s.frees:
                    how, fline, _ = s.frees[i]
                    base = k.split(".")[0]
                    m = self.mem.get(base)
                    if m and m[0] == "freed":
                        self.finding("CWE-415", "Double free", c, how,
                                     [Step(self.file, m[2], f"{base} freed with {m[1]}"), Step(self.file, line, f"passed to {short}()"),
                                      Step(cfile, fline, f"freed again with {how}")])
                    elif m and m[0] == "alloc" and R.RIGHT_RELEASE.get(m[1]) not in (None, how):
                        self.finding("CWE-762", "Mismatched memory management routines", c, how,
                                     [Step(self.file, m[2], f"{base} allocated with {m[1]}"), Step(self.file, line, f"passed to {short}()"),
                                      Step(cfile, fline, f"released with {how}; needs {R.RIGHT_RELEASE[m[1]]}")])
                    self.mem[base] = ("freed", how, line)
                    self._note_param(k, self.param_frees, (how, line, c.start_point[1]))
                if k and i in s.out_mem:                                         # void f(char *&p) { p = new char[9]; }
                    state = s.out_mem[i]
                    self.mem[k.split(".")[0]] = (state[0], state[1], line)
            if t is None:
                continue
            for hit in s.sinks:
                if hit.param == i:
                    path = t.path + (Step(self.file, line, f"passed to {short}()"),) + hit.inner
                    self.hits.append((Taint(t.labels, path), hit.cwe, hit.title, hit.sink, hit.line, hit.col, hit.file, hit.function))
            for (pi, cls, fld) in s.fields:
                if pi == i and "source" in t.labels:
                    self.proj.field_taint[(cls, fld)] = union(self.proj.field_taint.get((cls, fld)),
                                                              t.extend(self.file, line, f"stored in {cls}::{fld}"))
        for i, ot in s.out.items():                                     # the callee wrote through argument i
            if i < len(args):
                src = ot if "source" in ot.labels else union(*[ts[int(l[1:])] for l in ot.labels
                                                               if l.startswith("p") and int(l[1:]) < len(ts)])
                if src is not None:
                    self.taint_into(args[i], src, c, f"written by {short}()")
        ret = union(*(ts[i] for i in s.returns_from if i < len(ts)))
        if s.returns_source is not None:
            ret = union(s.returns_source.extend(self.file, line, f"returned by {short}()"), ret)
        return ret


# ------------------------------------------------------------------------------- the project
class CScanner:
    def __init__(self, parsed_files):
        self.proj = Project(parsed_files)
        self.summaries = {}

    def _analyze_all(self):
        return [Analysis(self.proj, f, self.summaries).run() for f in self.proj.functions]

    def _state(self):
        return ({k: v.signature() for k, v in self.summaries.items()}, len(self.proj.field_taint), len(self.proj.global_taint))

    def run(self, max_rounds: int = 6):
        for _ in range(max_rounds):
            before = self._state()
            new = {}
            for a in self._analyze_all():
                s = CSummary()
                for t in a.returns:
                    s.returns_from |= {int(l[1:]) for l in t.labels if l.startswith("p")}
                    if "source" in t.labels:
                        s.returns_source = union(s.returns_source, t)
                s.returns_alloc = a.returns_alloc
                s.returns_freed = a.returns_freed
                s.out_mem = dict(a.out_mem)
                for t, cwe, title, sink, line, col, file, func in a.hits:
                    for l in t.labels:
                        if l.startswith("p"):
                            s.sinks.append(SinkHit(int(l[1:]), cwe, title, sink, file, line, col, func, t.path[1:]))
                s.out = dict(getattr(a, "out_writes", {}))
                s.frees, s.uses, s.fields = dict(a.param_frees), dict(a.param_uses), list(set(a.field_stores))
                if a.fn.name != a.fn.short:
                    new.setdefault(a.fn.name, s)                                # Class::method, exactly
                old = new.get(a.fn.short)
                if old is None:
                    new[a.fn.short] = copy.deepcopy(s) if a.fn.name != a.fn.short else s
                else:
                    old.returns_from |= s.returns_from
                    old.returns_source = union(old.returns_source, s.returns_source)
                    old.returns_alloc = old.returns_alloc or s.returns_alloc
                    old.sinks += s.sinks
                    for k, v in s.out.items():
                        old.out[k] = union(old.out.get(k), v)
                    old.frees = {**s.frees, **old.frees}
                    old.uses = {**s.uses, **old.uses}
                    old.fields = list(set(old.fields) | set(s.fields))
                    old.returns_freed = old.returns_freed or s.returns_freed
                    old.out_mem = {**s.out_mem, **old.out_mem}
            self.summaries.clear()
            self.summaries.update(new)
            if self._state() == before:
                break
        findings = {}
        for a in self._analyze_all():
            for t, cwe, title, sink, line, col, file, func in a.hits:
                if "source" in t.labels:
                    f = Finding(cwe, title, file, line, col, func, sink, list(t.path) + [Step(file, line, f"reaches {sink}")])
                    findings.setdefault(f.key(), f)
            for f in a.direct:
                findings.setdefault(f.key(), f)
        return sorted(findings.values(), key=lambda f: (f.file, f.line, f.cwe))


def scan_files(files):
    """files: [(relative path, source text)] -> findings."""
    parsed = []
    for path, text in files:
        try:
            parsed.append((path, cfamily.parse(path, text)))
        except cfamily.Unavailable:
            return []
    return CScanner(parsed).run()


def scan_path(path):
    """Findings for every C/C++ file under path (or path itself)."""
    from pathlib import Path
    from ..repo.files import is_cfamily, iter_files, language, read_text
    path = Path(path)
    if path.is_file():
        return scan_files([(path.name, read_text(path))]) if is_cfamily(language(path)) else []
    return scan_files([(p, read_text(path / p)) for p in iter_files(path) if is_cfamily(language(p))])
