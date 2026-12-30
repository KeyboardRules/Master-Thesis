"""
Hybrid linearization: Slice -> text record for Qwen2.5-Coder (thesis step B3), corpus v2.

Consumes `Slice` objects from `apis.backward_slice` and renders the hybrid format defined in
LINEARIZATION.md: a code-sequential [SLICE] block (with role tags, the tainted symbol ⟦t⟧,
and explicit [INCLUDE→]/[INHERIT→] boundary hops) plus a graph-structural [EDGES] block of
def-use / call / include / inherit triples over local ids n0,n1,…. Then wraps it in the
Qwen2.5 chat template whose assistant target ends in a single scored label token.

Produces, per sink seed, up to 3 ablation renderings so F1/PR-AUC compare on identical seeds:
  variant="cross-module"  full slice (INCLUDE/EXTENDS hops kept)      -> our method
  variant="intra-file"    slice built with intra_file_only=True        -> baseline 2
  variant="no-slice"      whole enclosing function text, no [EDGES]     -> baseline 1

Changes in v2 (see build/THREATS_TO_VALIDITY.md §10):
  * labels come from the fix commit (apis.patch_label), not from the slicer's own verdict,
    and one label is shared by all three variants of a seed;
  * each slice line shows the real source statement (v1 showed `get_node_code`, which drops
    call arguments, so 31% of patch-touching slices rendered identically before/after the fix);
  * no checkout path reaches the prompt (v1 leaked `/tmp/p2_<id>_vuln_…` / `_fixed_…`);
  * over-budget records drop the lines farthest from the sink (v1 cut the tail, which could
    remove the sink and the whole [EDGES] block); the no-slice text is a window around the
    sink and marks the sink line, so the baseline knows which sink it is asked about;
  * early-exit guards on the slice's variables are part of the slice, tagged [GRD]
    (apis.php_guards). Data dependence alone never reaches them, and 37% of the fixes add one.
"""
import json
import os
import re
from collections import defaultdict, deque
from typing import Dict, List, Optional, Sequence, Set, Tuple

from apis.php_guards import Guard, find_guards, guards_for, variables
from apis.const import (NODE_INDEX, NODE_CODE, NODE_LINENO, NODE_TYPE, NODE_FUNCID,
                        NODE_CLASSID, NODE_ENDLINENO, NODE_FILEID)
from apis.vuln_model import (
    POTENTIAL_SOURCE_MODEL, POTENTIAL_SINK_MODEL, BASIC_SANITIZE_FUNCTIONS,
    EXTERNAL_SANITIZE_FUNCTIONS, VULN_TYPE_ID_TO_STRING,
)

SYSTEM_PROMPT = (
    "You are a PHP taint-analysis judge. Given a program slice (code + data-flow edges), "
    "decide if untrusted input reaches the sink unsanitized."
)
DEFAULT_MAX_CHARS = 6000          # ~2k Qwen tokens of PHP: fits --max_len 2048 with the wrapper
EDGE_SHARE = 0.25                 # at most this share of the budget goes to the [EDGES] block
MAX_STMT_LINES = 6                # a multi-line statement is followed for at most this many lines
MAX_LINE_CHARS = 240              # one rendered statement is capped (minified code)
_SUPERGLOBAL_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b")
_TMP_PATH_RE = re.compile(r"/tmp/p2_[^/\s\]]*/")
_STR_RE = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
_FUNC_NAME_RE = re.compile(r"\bfunction\s+&?\s*([A-Za-z_]\w*)")
_CLASS_NAME_RE = re.compile(r"\b(?:class|trait|interface|enum)\s+([A-Za-z_]\w*)")
# AST container types: their line is a declaration/brace, not a data-flow statement. They are
# never counted as "touching the patch" (a fix adding an import at line 2 would otherwise
# label every slice that passes through that file's AST_TOPLEVEL node at line 1).
_STRUCTURAL_TYPES = {"AST_TOPLEVEL", "AST_CLASS", "AST_STMT_LIST"}
# PHPJoy copies this stub into every project; its "sinks" are not project code.
_STUB_FILE = "PHPJOERN_PREDEFINE.php"


# ------------------------------------------------------------------ node helpers ---------
def _attr(node, key, default=None):
    try:
        v = node[key]
        return v if v is not None else default
    except Exception:
        try:
            return node.get(key, default)
        except Exception:
            return default


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _code(af, node) -> str:
    try:
        return (af.code_step.get_node_code(node) or "").strip()
    except Exception:
        return str(_attr(node, NODE_CODE, "")).strip()


def _placeholder(code: str) -> bool:
    return (not code) or code == "None" or code.startswith("NOT_SUPPORT_FOR_")


class RenderContext:
    """Per-graph caches + checkout-relative paths. Create one per loaded E-CPG: node ids and
    file ids are only meaningful within one graph."""

    def __init__(self, af, root: Optional[str] = None):
        self.af = af
        self._roots: List[str] = []
        if root:
            for r in (str(root), os.path.realpath(str(root))):
                r = r.replace("\\", "/").rstrip("/") + "/"
                if r not in self._roots:
                    self._roots.append(r)
        self._file: Dict[object, Optional[str]] = {}
        self._lines: Dict[str, Optional[List[str]]] = {}
        self._func: Dict[object, dict] = {}
        self._guards: Dict[str, List[Guard]] = {}

    # -- paths ------------------------------------------------------------------------
    def abs_file(self, node) -> Optional[str]:
        fid = _attr(node, NODE_FILEID)
        if fid is not None and fid in self._file:
            return self._file[fid]
        try:
            f = self.af.fig_step.get_belong_file(node) or None
        except Exception:
            f = None
        if fid is not None:
            self._file[fid] = f
        return f

    def rel(self, path: Optional[str]) -> str:
        if not path:
            return "?"
        p = str(path).replace("\\", "/")
        for r in self._roots:
            if p.startswith(r):
                return p[len(r):]
        return _TMP_PATH_RE.sub("", p).lstrip("/")

    def scrub(self, text: str) -> str:
        """Last line of defence: no checkout path may reach the prompt."""
        for r in self._roots:
            text = text.replace(r, "")
        return _TMP_PATH_RE.sub("", text)

    # -- source text --------------------------------------------------------------------
    def lines(self, path: Optional[str]) -> Optional[List[str]]:
        if not path:
            return None
        if path not in self._lines:
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    self._lines[path] = f.read().splitlines()
            except OSError:
                self._lines[path] = None
        return self._lines[path]

    def statement(self, path: Optional[str], ln: int) -> Optional[Tuple[str, int]]:
        """(text, last_line) of the source statement starting at `ln`, following unbalanced
        brackets onto continuation lines. None if the file is unreadable."""
        ls = self.lines(path)
        if not ls or ln < 1 or ln > len(ls):
            return None
        parts, depth, end = [], 0, ln
        for i in range(ln - 1, min(len(ls), ln - 1 + MAX_STMT_LINES)):
            s = ls[i].strip()
            parts.append(s)
            end = i + 1
            bare = re.sub(r"(//|#).*$", "", _STR_RE.sub("''", s))
            depth += bare.count("(") + bare.count("[") - bare.count(")") - bare.count("]")
            if depth <= 0:
                break
        text = " ".join(p for p in parts if p)
        if len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + " …"
        return text, end

    def block(self, path: str, start: int, end: int) -> str:
        """Lines start..end joined into one capped string."""
        ls = self.lines(path) or []
        text = " ".join(x for x in (l.strip() for l in ls[start - 1:end]) if x)
        return text if len(text) <= MAX_LINE_CHARS else text[:MAX_LINE_CHARS] + " …"

    # -- guards -------------------------------------------------------------------------
    def guards_on(self, stmts) -> List[Tuple[str, Guard, int]]:
        """[(path, guard, index of the first statement it protects)] for the given statements
        [(path, line, text, first line of the enclosing function)]. Patch-blind."""
        used: Dict[tuple, Set[str]] = defaultdict(set)
        for path, _, text, fstart in stmts:
            used[(path, fstart)] |= variables(text)
        found: Dict[tuple, Tuple[str, Guard, int]] = {}
        for i, (path, ln, _, fstart) in enumerate(stmts):
            if not path or not ln:
                continue
            if path not in self._guards:
                ls = self.lines(path)
                self._guards[path] = find_guards("\n".join(ls)) if ls else []
            for g in guards_for(self._guards[path], ln, used[(path, fstart)], max(1, fstart)):
                found.setdefault((path, g.start), (path, g, i))
        return list(found.values())

    # -- enclosing function -------------------------------------------------------------
    def func_info(self, node) -> dict:
        """{name, klass, start, end} of the function/method/file enclosing `node`."""
        funcid = _attr(node, NODE_FUNCID)
        if funcid in self._func:
            return self._func[funcid]
        info = {"name": "<toplevel>", "klass": None, "start": 0, "end": 0}
        fn = None
        if funcid is not None:
            try:
                fn = self.af.get_node_itself(funcid)
            except Exception:
                fn = None
        path = self.abs_file(node)
        ls = self.lines(path) or []
        if fn is not None:
            ftype = str(_attr(fn, NODE_TYPE, ""))
            start = _int(_attr(fn, NODE_LINENO))
            end = _int(_attr(fn, NODE_ENDLINENO))
            if ftype.endswith("TOPLEVEL"):
                info.update(start=1, end=end or len(ls))
            else:
                name = str(_attr(fn, "name", "") or "")
                if not name or "/" in name or name == "None":
                    m = _FUNC_NAME_RE.search(ls[start - 1]) if 0 < start <= len(ls) else None
                    name = m.group(1) if m else ("<closure>" if "CLOSURE" in ftype else "<func>")
                info.update(name=name, start=start, end=end or start)
                try:
                    cnode = self.af.get_node_itself(_attr(fn, NODE_CLASSID)) \
                        if _attr(fn, NODE_CLASSID) else None
                except Exception:
                    cnode = None
                if cnode is not None and str(_attr(cnode, NODE_TYPE, "")).endswith("CLASS"):
                    klass = str(_attr(cnode, "name", "") or "")
                    cl = _int(_attr(cnode, NODE_LINENO))
                    if (not klass or klass == "None") and 0 < cl <= len(ls):
                        m = _CLASS_NAME_RE.search(ls[cl - 1])
                        klass = m.group(1) if m else ""
                    info["klass"] = klass or None
        self._func[funcid] = info
        return info

    def unit(self, node) -> Tuple[str, str, Optional[str]]:
        fi = self.func_info(node)
        return self.rel(self.abs_file(node)), fi["name"], fi["klass"]


# ------------------------------------------------------------------ roles ----------------
def _role_sets(vuln_type):
    vt = VULN_TYPE_ID_TO_STRING.get(vuln_type)
    sink_funcs = set(POTENTIAL_SINK_MODEL.get(vt, set()))
    san_funcs = set(BASIC_SANITIZE_FUNCTIONS)
    if vt in EXTERNAL_SANITIZE_FUNCTIONS:
        san_funcs |= set(EXTERNAL_SANITIZE_FUNCTIONS[vt])
    return sink_funcs, san_funcs


def _calls(text: str, funcs: Set[str]) -> bool:
    return any(re.search(r"\b" + re.escape(f) + r"\s*\(", text) for f in funcs)


def _tags(text: str, has_sink: bool, sink_funcs: Set[str], san_funcs: Set[str]) -> List[str]:
    tags = []
    if _SUPERGLOBAL_RE.search(text):
        tags.append("SRC")
    if _calls(text, san_funcs):
        tags.append("SAN")
    if has_sink or _calls(text, sink_funcs):
        tags.append("SNK")
    return tags


def _tainted_symbol(edges: Sequence[dict]) -> str:
    for e in edges:
        if e.get("var"):
            return "$" + e["var"].split(",")[0].lstrip("$")
    return ""


# ------------------------------------------------------------------ slice render ---------
def _sink_distances(sl) -> Dict[int, int]:
    adj = defaultdict(set)
    for e in sl.edges:
        adj[e["src"]].add(e["dst"]); adj[e["dst"]].add(e["src"])
    sink = sl.sink[NODE_INDEX]
    dist, q = {sink: 0}, deque([sink])
    while q:
        cur = q.popleft()
        for nxt in adj[cur]:
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                q.append(nxt)
    return dist


def _group_lines(ctx: RenderContext, sl, order: List[int]) -> List[dict]:
    """Merge slice nodes into source statements: one rendered line per statement, in order of
    first appearance. v1 emitted one line per AST node (an ARG_LIST, a PARAM, ...), mostly
    `NOT_SUPPORT_FOR_*` placeholders."""
    groups: List[dict] = []
    cover: Dict[tuple, int] = {}
    for nid in order:
        node = sl.nodes.get(nid)
        if node is None:
            continue
        path = ctx.abs_file(node)
        ln = _int(_attr(node, NODE_LINENO))
        key = (path, ln) if ln else (path, None, nid)
        g = cover.get(key)
        if g is None:
            st = ctx.statement(path, ln) if ln else None
            if st and st[0]:
                text, end = st
            else:
                code = _code(ctx.af, node)
                text, end = ("" if _placeholder(code) else code), ln
            g = len(groups)
            groups.append({"path": path, "start": ln, "end": end or ln, "text": text,
                           "nodes": [], "unit": ctx.unit(node), "guard": False,
                           "func": ctx.func_info(node)["start"]})
            if ln:
                for x in range(ln, (end or ln) + 1):
                    cover.setdefault((path, x), g)
            else:
                cover[key] = g
        groups[g]["nodes"].append(nid)
    return groups


def _add_guards(ctx: RenderContext, groups: List[dict]) -> List[dict]:
    """Insert each guard before the first statement it protects. A guard whose `if` line is
    already on the slice (control context) is completed in place, so its exit is visible."""
    at = {(g["path"], g["start"]): i for i, g in enumerate(groups)}
    before: Dict[int, List[dict]] = defaultdict(list)
    for path, gd, i in ctx.guards_on([(g["path"], g["start"], g["text"], g["func"]) for g in groups]):
        text = ctx.block(path, gd.start, gd.end)
        j = at.get((path, gd.start))
        if j is not None:
            groups[j].update(text=text, end=max(groups[j]["end"], gd.end), guard=True)
        else:
            before[i].append({"path": path, "start": gd.start, "end": gd.end, "text": text,
                              "nodes": [], "unit": groups[i]["unit"], "guard": True,
                              "func": groups[i]["func"], "protects": groups[i]["nodes"]})
    out = []
    for i, g in enumerate(groups):
        out.extend(sorted(before[i], key=lambda x: x["start"]))
        out.append(g)
    return out


def _render_slice(ctx: RenderContext, sl, cwe: str, vuln_type, max_chars: int,
                  include_edges: bool,
                  include_guards: bool = True) -> Tuple[str, List[Tuple[str, int, int]]]:
    """Render one slice. Returns (text, visible spans [(rel_file, first_line, last_line)])."""
    sink_id = sl.sink[NODE_INDEX]
    sink_funcs, san_funcs = _role_sets(vuln_type)
    order = list(sl.witness) if sl.witness else sorted(
        sl.nodes.keys(),
        key=lambda i: (ctx.rel(ctx.abs_file(sl.nodes[i])), _int(_attr(sl.nodes[i], NODE_LINENO))))
    if sink_id not in order:
        order.append(sink_id)
    groups = _group_lines(ctx, sl, order)
    if include_guards:
        groups = _add_guards(ctx, groups)
    dist = _sink_distances(sl)
    node2g = {nid: gi for gi, g in enumerate(groups) for nid in g["nodes"]}
    trace = _tainted_symbol([e for nid in order for e in sl.edges if e["dst"] == nid])

    for g in groups:
        # a guard sits one step behind the statement it protects, so it is dropped before it
        g["link"] = g["nodes"] or g.get("protects", [])
        g["dist"] = min((dist.get(n, 10 ** 6) for n in g["link"]), default=10 ** 6) \
            + (0 if g["nodes"] else 1)
        g["tags"] = (["GRD"] if g["guard"] else []) \
            + _tags(g["text"], sink_id in g["nodes"], sink_funcs, san_funcs)
        if not g["text"] and sink_id in g["nodes"]:
            g["text"] = "<sink>"
    # never dropped: the sink statement and source statements
    protected = {gi for gi, g in enumerate(groups) if "SNK" in g["tags"] and sink_id in g["nodes"]}
    protected |= {gi for gi, g in enumerate(groups) if "SRC" in g["tags"] and g["nodes"]}

    # group-level edges, de-duplicated, nearest to the sink first
    gedges, seen = [], set()
    for e in sl.edges:
        a, b = node2g.get(e["src"]), node2g.get(e["dst"])
        if a is None or b is None or a == b:
            continue
        k = (a, b, e["rel"], e.get("var") or "")
        if k not in seen:
            seen.add(k)
            gedges.append(k)
    gedges.sort(key=lambda k: min(groups[k[0]]["dist"], groups[k[1]]["dist"]))

    head = f"<META> cwe={cwe} boundary={sl.boundary_type} vartrace=⟦t⟧{trace or '$?'}"

    def render(keep: Set[int], n_edges: int) -> Tuple[str, List[Tuple[str, int, int]]]:
        lines, local, spans = [head, "[SLICE]"], {}, []
        prev_unit, prev = None, None
        for gi, g in enumerate(groups):
            if gi not in keep or not g["text"]:
                continue
            if prev is not None and prev is not g["link"]:
                hop = next((e for e in sl.edges
                            if (e["src"] in prev and e["dst"] in g["link"])
                            or (e["dst"] in prev and e["src"] in g["link"])),
                           None)
                if hop and hop["rel"] == "INCLUDE":
                    lines.append(f"[INCLUDE→ {g['unit'][0]}]")
                elif hop and hop["rel"] in ("EXTENDS", "TRAIT"):
                    lines.append(f"[INHERIT→ {g['unit'][2] or '?'}::{g['unit'][1]}]")
            if g["unit"] != prev_unit:
                f, fn, cls = g["unit"]
                lines.append(f"[UNIT file={f} func={fn}" + (f" class={cls}" if cls else "") + "]")
                prev_unit = g["unit"]
            local[gi] = f"n{len(local)}"
            text = g["text"]
            if trace:
                text = re.sub(r"(?<![\w$])" + re.escape(trace) + r"\b", "⟦t⟧" + trace, text)
            tag = "".join(f"[{t}]" for t in g["tags"])
            lines.append(f" {local[gi]} [Ln {g['start'] or '?'}] {tag + ' ' if tag else ''}{text}")
            spans.append((g["unit"][0], g["start"], g["end"]))
            prev = g["link"]
        dropped = sum(1 for gi, g in enumerate(groups) if g["text"] and gi not in keep)
        if dropped:
            lines.append(f"[TRUNCATED {dropped} lines]")
        lines.append("[/SLICE]")
        if include_edges:
            lines.append("[EDGES]")
            shown = 0
            for a, b, rel, var in gedges:
                if shown >= n_edges:
                    break
                if a in local and b in local:
                    lines.append(f" {local[a]} -{rel}{'(' + var + ')' if var else ''}-> {local[b]}")
                    shown += 1
            lines.append("[/EDGES]")
        return ctx.scrub("\n".join(lines)), spans

    keep = set(range(len(groups)))
    n_edges = len(gedges)
    text, spans = render(keep, n_edges)
    if include_edges and len(text) > max_chars:              # 1) cap the EDGES block
        budget, n_edges = int(max_chars * EDGE_SHARE), 0
        for a, b, rel, var in gedges:                        # upper bound of one edge line
            budget -= len(rel) + len(var) + 18
            if budget < 0:
                break
            n_edges += 1
        text, spans = render(keep, n_edges)
    droppable = sorted((gi for gi in keep if gi not in protected),
                       key=lambda gi: groups[gi]["dist"], reverse=True)
    while len(text) > max_chars and droppable:              # 2) drop lines farthest from sink
        excess = len(text) - max_chars
        while droppable and excess > 0:
            gi = droppable.pop(0)
            keep.discard(gi)
            excess -= len(groups[gi]["text"]) + 20
        text, spans = render(keep, n_edges)
    if len(text) > max_chars:                                # 3) protected lines alone too long
        text = text[:max_chars] + "\n[TRUNCATED]"
    return text, spans


def linearize_slice(sl, af, cwe: str, vuln_type, max_chars: int = DEFAULT_MAX_CHARS,
                    include_edges: bool = True, ctx: Optional[RenderContext] = None) -> str:
    """Render one Slice into the hybrid [SLICE]/[EDGES] record (LINEARIZATION.md §3).
    include_edges=False drops the [EDGES] block -> code-only rendering (ablation A3)."""
    return _render_slice(ctx or RenderContext(af), sl, cwe, vuln_type, max_chars, include_edges)[0]


# ------------------------------------------------------------------ no-slice render ------
def _reconstruct_body(af, fn) -> Optional[str]:
    """Fallback: rebuild the function body from its AST statements, one per source line."""
    try:
        kids = af.filter_ast_child_nodes(fn)
    except Exception:
        return None
    by_line: Dict[int, str] = {}
    for k in kids:
        ln = _attr(k, NODE_LINENO)
        if ln is None or ln in by_line:
            continue
        code = _code(af, k)
        if code and not code.startswith("NOT_SUPPORT_FOR_"):
            by_line[ln] = code
    if not by_line:
        return None
    return "\n".join(f"{by_line[ln]}" for ln in sorted(by_line))


def _render_function(ctx: RenderContext, sink_node, cwe: str,
                     max_chars: int) -> Tuple[str, List[Tuple[str, int, int]]]:
    """Baseline-1 'no-slice': source of the function enclosing the sink, sink line marked
    `[SNK]`, cut to a window around the sink when over budget. No EDGES block."""
    path = ctx.abs_file(sink_node)
    ls = ctx.lines(path)
    fi = ctx.func_info(sink_node)
    s = _int(_attr(sink_node, NODE_LINENO))
    body, spans = None, []
    if ls and fi["start"] and s:
        a, b = max(1, fi["start"]), min(len(ls), max(fi["end"], s))
        text_of = {i: ("[SNK] " if i == s else "") + ls[i - 1] for i in range(a, b + 1)}
        lo = hi = min(max(s, a), b)
        size = len(text_of[lo]) + 1
        while (lo > a or hi < b):                             # grow a window around the sink
            grew = False
            for cand in ((lo - 1, "lo"), (hi + 1, "hi")):
                i, side = cand
                if a <= i <= b and size + len(text_of[i]) + 1 <= max_chars - 200:
                    size += len(text_of[i]) + 1
                    lo, hi = (i, hi) if side == "lo" else (lo, i)
                    grew = True
            if not grew:
                break
        body = "\n".join(text_of[i] for i in range(lo, hi + 1))
        if lo > a:
            body = f"[TRUNCATED {lo - a} lines]\n" + body
        if hi < b:
            body += f"\n[TRUNCATED {b - hi} lines]"
        spans = [(ctx.rel(path), lo, hi)]
    if body is None:
        fn = None
        try:
            fn = ctx.af.get_node_itself(_attr(sink_node, NODE_FUNCID))
        except Exception:
            fn = None
        body = _reconstruct_body(ctx.af, fn) if fn is not None else None
        sink_code = _code(ctx.af, sink_node)
        body = (body + "\n" if body else "") + "[SNK] " + sink_code
        if len(body) > max_chars:
            body = "[TRUNCATED]\n" + body[-max_chars:]
        spans = [(ctx.rel(path), s, s)] if s else []
    text = f"<META> cwe={cwe} boundary=intra variant=no-slice\n[SLICE]\n{body}\n[/SLICE]"
    return ctx.scrub(text), spans


def linearize_function_text(sink_node, af, cwe: str, max_chars: int = DEFAULT_MAX_CHARS,
                            ctx: Optional[RenderContext] = None) -> str:
    return _render_function(ctx or RenderContext(af), sink_node, cwe, max_chars)[0]


# ------------------------------------------------------------------ labels ---------------
def patch_hit(ctx: RenderContext, patch, side: str, slices, sink_node) -> str:
    """'line' if any slice statement, or a guard protecting one, touches a line the fix changed
    on this side, 'func' if only the sink's enclosing function does, else 'none'."""
    stmts = {}
    for sl in slices:
        for node in sl.nodes.values():
            if str(_attr(node, NODE_TYPE, "")) in _STRUCTURAL_TYPES:
                continue
            ln = _int(_attr(node, NODE_LINENO))
            path = ctx.abs_file(node)
            if not ln or not path:
                continue
            st = ctx.statement(path, ln)
            if patch.touches(side, ctx.rel(path), ln, st[1] if st else ln):
                return "line"
            stmts[(path, ln)] = (path, ln, st[0] if st else "", ctx.func_info(node)["start"])
    for path, g, _ in ctx.guards_on(list(stmts.values())):
        if patch.touches(side, ctx.rel(path), g.start, g.end):
            return "line"
    fi = ctx.func_info(sink_node)
    if fi["start"] and patch.touches(side, ctx.rel(ctx.abs_file(sink_node)), fi["start"],
                                     fi["end"] or fi["start"]):
        return "func"
    return "none"


def label_from_hit(hit: str, side: str) -> Tuple[str, str]:
    """(label, label_source). Only `patch` rows are tied to the CVE in either direction."""
    if hit == "line":
        return ("VULNERABLE" if side == "pre" else "SAFE"), "patch"
    if hit == "func":
        return "SAFE", "ambiguous"
    return "SAFE", "background"


# ------------------------------------------------------------------ chat wrapping --------
def to_chat_example(record_text: str, sl, cwe: str, split: str, sample_id: str,
                    variant: str, label: Optional[str] = None,
                    boundary: Optional[str] = None) -> dict:
    """Wrap a rendered record into a QLoRA SFT row (prompt + scored target)."""
    label = label or getattr(sl, "verdict", "SAFE")
    boundary = boundary or getattr(sl, "boundary_type", "intra")
    prompt = (
        f"<|im_start|>system\n{SYSTEM_PROMPT}<|im_end|>\n"
        f"<|im_start|>user\n{record_text}<|im_end|>\n"
        f"<|im_start|>assistant\n"
    )
    target = f"verdict={label} cwe={cwe} boundary={boundary}"
    return {
        "id": sample_id, "cwe": cwe, "boundary": boundary, "variant": variant,
        "label": label, "split": split, "prompt": prompt, "target": target,
    }


# ------------------------------------------------------------------ orchestration --------
def build_ft_dataset(af, vuln_type, cwe: str, sample_id: str, split: str,
                     out_fp, variants=("cross-module", "intra-file", "no-slice"),
                     include_edges: bool = True, side: Optional[str] = None, patch=None,
                     root: Optional[str] = None, max_chars: int = DEFAULT_MAX_CHARS,
                     include_guards: bool = True):
    """
    Run the slicer on the (already-loaded) E-CPG and append one JSONL row per variant per
    sink seed to `out_fp`. `side` is "pre" (fix^1 checkout) or "post" (fix checkout),
    `patch` the parsed fix.diff (apis.patch_label.Patch) and `root` the checkout directory.
    Without a patch the label falls back to the slicer verdict (label_source="slicer"),
    which is only fit for smoke tests -- the trainer refuses such rows. include_guards=False
    hides the [GRD] lines from the prompts (ablation); labels do not depend on it.
    """
    from apis.backward_slice import run_slicing        # local import to avoid cycles
    ctx = RenderContext(af, root)
    need_full = "cross-module" in variants or "no-slice" in variants
    full = run_slicing(af, vuln_type) if need_full else []
    intra = run_slicing(af, vuln_type, intra_file_only=True) if "intra-file" in variants else []
    full_by = {sl.sink[NODE_INDEX]: sl for sl in full}
    intra_by = {sl.sink[NODE_INDEX]: sl for sl in intra}
    if need_full and "intra-file" in variants:          # every variant must share the seed set
        seeds = [s for s in full_by if s in intra_by]
    else:
        seeds = list(full_by or intra_by)

    # Buffer and write once: a sample contributes all of its renderings or none, so the
    # variants keep an identical seed set even if the caller's time budget expires mid-way.
    buf: List[str] = []
    for sid in seeds:
        fsl, isl = full_by.get(sid), intra_by.get(sid)
        base = fsl or isl
        if os.path.basename(ctx.rel(ctx.abs_file(base.sink))) == _STUB_FILE:
            continue
        if patch is not None and side in ("pre", "post"):
            hit = patch_hit(ctx, patch, side, [s for s in (fsl, isl) if s], base.sink)
            label, source = label_from_hit(hit, side)
        else:
            hit, label, source = None, base.verdict, "slicer"
        common = {
            "side": side, "seed": f"{side or 'na'}:{sid}",
            "sink": f"{ctx.rel(ctx.abs_file(base.sink))}:{_int(_attr(base.sink, NODE_LINENO))}",
            "label_source": source, "patch_hit": hit, "corpus_version": 2,
        }
        renders = []
        if "cross-module" in variants:
            renders.append(("cross-module", fsl,
                            _render_slice(ctx, fsl, cwe, vuln_type, max_chars, include_edges,
                                          include_guards)))
        if "intra-file" in variants:
            renders.append(("intra-file", isl,
                            _render_slice(ctx, isl, cwe, vuln_type, max_chars, include_edges,
                                          include_guards)))
        if "no-slice" in variants:
            renders.append(("no-slice", base, _render_function(ctx, base.sink, cwe, max_chars)))
        for variant, sl, (text, spans) in renders:
            # target boundary as in v1: each slice arm its own, no-slice the full slice's
            row = to_chat_example(text, sl, cwe, split, sample_id, variant, label=label,
                                  boundary=sl.boundary_type)
            row.update(common)
            row["slicer_verdict"] = sl.verdict
            row["patch_visible"] = (any(patch.touches(side, f, a, b) for f, a, b in spans)
                                    if hit is not None else None)
            buf.append(json.dumps(row))

    if buf:
        out_fp.write("\n".join(buf) + "\n")
        out_fp.flush()
    return len(buf)
