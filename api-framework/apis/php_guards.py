"""
Early-exit guards in PHP source: `if (<cond>) { ...; throw|return|exit|die|continue|break ... }`.

Why: the backward slicer follows data dependence, so a validation such as
    if (!$this->model->hasAttribute($rule['field'])) { throw new BadRequestHttpException(); }
is never on a slice, although it is what makes the following statements safe. 358 of the 977
fix commits (37%) add an `if` with an early exit; without guards the pre-fix and post-fix slices
of such a CVE show the same statements and the fix is invisible to the model.

Guards are found from the source text alone. This module knows nothing about the patch, so the
same rule applies to vulnerable and fixed code. Heuristic limits: only `if`/`elseif` with a brace
body or a single statement (no `if: ... endif;`, no `cond or die()`), and the exit must be the last
statement of the body. Pure standard library.
"""
import re
from typing import Dict, List, NamedTuple, Set

_IF = re.compile(r"\b(?:else\s*)?if\s*\(", re.IGNORECASE)
_EXIT = re.compile(r"(?:throw|return|exit|die|continue|break)\b", re.IGNORECASE)
_VAR = re.compile(r"\$[A-Za-z_]\w*")
_OPEN_TAG = re.compile(r"<\?(?:php\b|=)", re.IGNORECASE)
_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_]\w*)\1[ \t]*\r?\n")
MAX_GUARD_LINES = 8            # a longer body is a branch of the program, not a guard


class Guard(NamedTuple):
    start: int                 # line of the `if`
    end: int                   # last line of its body
    scope_end: int             # last line of the innermost block containing the guard
    variables: frozenset       # variables read by the condition, without $this


def variables(text: str) -> Set[str]:
    return set(_VAR.findall(text)) - {"$this"}


def mask(src: str) -> str:
    """Blank out inline HTML, comments and string bodies, keeping offsets and newlines, so that
    brackets and keywords inside them are not mistaken for code."""
    out = list(src)
    i, n = 0, len(src)

    def blank(a, b):
        for k in range(a, min(b, n)):
            if out[k] not in "\r\n":
                out[k] = " "

    php = False
    while i < n:
        if not php:
            m = _OPEN_TAG.search(src, i)
            j = m.end() if m else n
            blank(i, j)
            i, php = j, True
            continue
        c, two = src[i], src[i:i + 2]
        if two == "?>":
            blank(i, i + 2)
            i, php = i + 2, False
        elif two == "//" or (c == "#" and two != "#["):
            j = i
            while j < n and src[j] != "\n" and src[j:j + 2] != "?>":
                j += 1
            blank(i, j)
            i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c in "'\"`":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            blank(i + 1, j)
            i = j + 1
        elif src.startswith("<<<", i) and _HEREDOC.match(src, i):
            m = _HEREDOC.match(src, i)
            e = re.compile(r"^[ \t]*" + m.group(2) + r"\b", re.MULTILINE).search(src, m.end())
            j = e.end() if e else n
            blank(i, j)
            i = j
        else:
            i += 1
    return "".join(out)


def _pairs(masked: str) -> Dict[int, int]:
    """offset of every opening bracket -> offset of its closing one."""
    close = {")": "(", "}": "{"}
    stacks = {"(": [], "{": []}
    out = {}
    for i, c in enumerate(masked):
        if c in stacks:
            stacks[c].append(i)
        elif c in close and stacks[close[c]]:
            out[stacks[close[c]].pop()] = i
    return out


def find_guards(src: str) -> List[Guard]:
    masked = mask(src)
    pairs = _pairs(masked)
    blocks = sorted((a, b) for a, b in pairs.items() if masked[a] == "{")
    starts = [0] + [m.end() for m in re.finditer("\n", masked)]

    import bisect

    def line(off):
        return bisect.bisect_right(starts, off)

    guards = []
    for m in _IF.finditer(masked):
        po = m.end() - 1
        pc = pairs.get(po)
        if pc is None:
            continue
        k = pc + 1
        while k < len(masked) and masked[k].isspace():
            k += 1
        if k >= len(masked) or masked[k] == ":":
            continue
        if masked[k] == "{":
            be = pairs.get(k)
            if be is None:
                continue
            body = masked[k + 1:be]
        else:
            be = masked.find(";", k)
            if be < 0:
                continue
            body = masked[k:be]
        stmts = [s.strip() for s in body.split(";") if s.strip()]
        if not stmts or not _EXIT.match(stmts[-1]):
            continue
        first, last = line(m.start()), line(be)
        if last - first >= MAX_GUARD_LINES:
            continue
        inner = [b for a, b in blocks if a < m.start() < b]
        scope_end = line(min(inner)) if inner else len(starts)
        # condition variables from the original text: "$x" inside a double-quoted string counts
        guards.append(Guard(first, last, scope_end, frozenset(variables(src[po:pc]))))
    return guards


def guards_for(guards: List[Guard], line_no: int, used: Set[str], first_line: int = 1) -> List[Guard]:
    """Guards that run before `line_no` in an enclosing block and test a variable in `used`."""
    return [g for g in guards
            if first_line <= g.start and g.end < line_no <= g.scope_end and g.variables & used]
