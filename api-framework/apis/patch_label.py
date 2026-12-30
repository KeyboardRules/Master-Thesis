"""
Ground-truth labelling from the CVE fix commit (corpus v2).

Why this exists: corpus v1 labelled every seed with the slicer's own verdict
(`Slice.verdict` = "a source was reached and not sanitised"). That is circular -- a model
trained on it learns to imitate the slicer, not to detect the CVE -- and it did not separate
patched from unpatched code (111 VULNERABLE cross-module rows before the fix vs 99 after it).

v2 takes the label from the fix commit instead. A seed (sink occurrence) is tied to the CVE
when its backward slice touches a line the fix changed:
    pre-fix checkout  (fix^1): slice touches a line the fix deletes/rewrites  -> VULNERABLE
    post-fix checkout (fix)  : slice touches a line the fix adds/rewrites     -> SAFE
Everything else is "background" (SAFE, not tied to this CVE) or "ambiguous" (the patch is in
the sink's enclosing function but not on the slice; dropped from training and scoring).

Pure standard library so it can be unit-tested without Neo4j / py2neo.
"""
import re
from typing import Dict, Iterable, Optional, Set

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# Changed lines that cannot carry a data-flow fix: blank, comments, lone braces/punctuation,
# PHP open/close tags, namespace / `use` imports. A hunk made only of these is ignored, so a
# reformatting or import shuffle in the fix commit does not label unrelated seeds.
_TRIVIAL = re.compile(
    r"""^\s*(?:
        $                                   # blank
      | //.* | \#.* | /\*.* | \*.*           # comments / docblocks / attributes
      | [{}()\[\];,]+\s*$                   # lone braces / punctuation
      | <\?php\s*$ | \?>\s*$                 # open / close tags
      | namespace\s.* | use\s+[\w\\]+.*;\s*$  # namespace / imports
    )$""",
    re.VERBOSE,
)


def is_trivial(line: str) -> bool:
    return bool(_TRIVIAL.match(line))


def norm_path(p: str) -> str:
    p = (p or "").strip().strip('"').split("\t")[0].replace("\\", "/")
    for prefix in ("a/", "b/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    return p.lstrip("/")


class Patch:
    """Changed line numbers of one fix commit, per side and per repo-relative file path."""

    def __init__(self):
        self.pre: Dict[str, Set[int]] = {}    # line numbers in the fix^1 (vulnerable) checkout
        self.post: Dict[str, Set[int]] = {}   # line numbers in the fix (patched) checkout

    def _side(self, side: str) -> Dict[str, Set[int]]:
        if side not in ("pre", "post"):
            raise ValueError(f"side must be 'pre' or 'post', got {side!r}")
        return self.pre if side == "pre" else self.post

    def lines(self, side: str, path: str) -> Set[int]:
        return self._side(side).get(norm_path(path), set())

    def files(self, side: str) -> Iterable[str]:
        return self._side(side).keys()

    def touches(self, side: str, path: str, start: int, end: Optional[int] = None) -> bool:
        changed = self.lines(side, path)
        if not changed or not start:
            return False
        end = end if end and end >= start else start
        return any(n in changed for n in range(int(start), int(end) + 1))

    def is_empty(self) -> bool:
        return not any(self.pre.values()) and not any(self.post.values())


def parse_unified_diff(text: str) -> Patch:
    """Parse a (git) unified diff into the changed line sets of both sides.

    Within a hunk, each contiguous run of -/+ lines is one change block:
      * substantive deletions -> those old lines are the pre-fix evidence;
        a pure insertion (no substantive deletion) marks the two old lines around the
        insertion point instead, since the vulnerable code is "missing a check here";
      * symmetric for the post-fix side (added lines, or the neighbours of a pure deletion);
      * for a pure insertion/deletion the neighbours are marked on BOTH sides. Otherwise the
        fixed counterpart of a vulnerable seed is lost whenever the slice runs past an inserted
        check without containing it (seen live: 8 pre-fix seeds, 0 post-fix ones).
    """
    p = Patch()
    fo: Optional[str] = None      # old path (None for /dev/null)
    fn: Optional[str] = None      # new path
    o = n = ro = rn = 0           # current old/new line, remaining old/new lines in hunk
    dels, adds = [], []
    run_o = run_n = 0

    def flush():
        nonlocal dels, adds
        if not dels and not adds:
            return
        sub_del = [ln for ln, t in dels if not is_trivial(t)]
        sub_add = [ln for ln, t in adds if not is_trivial(t)]
        # neighbours only mean something when the file exists on both sides
        one_sided = bool(fo and fn) and bool(sub_del) != bool(sub_add)
        if fo:
            pre = p.pre.setdefault(fo, set())
            pre.update(sub_del)
            if one_sided:                                # pure insertion or pure deletion
                pre.update(x for x in (run_o - 1, o) if x > 0)
        if fn:
            post = p.post.setdefault(fn, set())
            post.update(sub_add)
            if one_sided:
                post.update(x for x in (run_n - 1, n) if x > 0)
        dels, adds = [], []

    for raw in text.splitlines():
        if ro <= 0 and rn <= 0:                  # outside a hunk body: headers
            flush()
            if raw.startswith("--- "):
                path = raw[4:]
                fo = None if path.strip().startswith("/dev/null") else norm_path(path)
            elif raw.startswith("+++ "):
                path = raw[4:]
                fn = None if path.strip().startswith("/dev/null") else norm_path(path)
            else:
                m = _HUNK.match(raw)
                if m:
                    o, ro = int(m.group(1)), int(m.group(2) or 1)
                    n, rn = int(m.group(3)), int(m.group(4) or 1)
            continue
        tag, body = raw[:1], raw[1:]
        if tag == "-":
            if not dels and not adds:
                run_o, run_n = o, n
            dels.append((o, body)); o += 1; ro -= 1
        elif tag == "+":
            if not dels and not adds:
                run_o, run_n = o, n
            adds.append((n, body)); n += 1; rn -= 1
        elif tag == "\\":                        # "\ No newline at end of file"
            continue
        else:                                    # context line ends a change block
            flush()
            o += 1; n += 1; ro -= 1; rn -= 1
    flush()
    p.pre = {k: v for k, v in p.pre.items() if v}
    p.post = {k: v for k, v in p.post.items() if v}
    return p


def load_patch(path) -> Optional[Patch]:
    """Read a fix.diff (PowerShell wrote them with a UTF-8 BOM). None if missing/unreadable."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            return parse_unified_diff(f.read())
    except OSError:
        return None
