"""
Unit tests for corpus v2 (patch-based labels, real-source rendering, leak/truncation fixes,
trainer data rules). Standard library only: no Neo4j, py2neo or torch needed.

    python -m unittest discover -s build/tests -v        # from the repo root
"""
import io
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "api-framework"))
sys.path.insert(0, os.path.join(REPO, "build"))
# apis/__init__.py imports the whole framework (py2neo). The modules under test only need
# apis.const / apis.vuln_model, so register the package without running its __init__.
_pkg = types.ModuleType("apis")
_pkg.__path__ = [os.path.join(REPO, "api-framework", "apis")]
sys.modules.setdefault("apis", _pkg)

from apis.patch_label import parse_unified_diff  # noqa: E402
from apis.php_guards import find_guards, guards_for  # noqa: E402
from apis import linearize as L  # noqa: E402
import ft_data  # noqa: E402
import corpus_stats  # noqa: E402

INDEX_PHP = """<?php
require 'lib.php';
$name = $_GET['name'];
$q = "SELECT * FROM u WHERE n='" . $name . "'";
run_query($q);
"""
LIB_PHP = """<?php
function run_query($sql) {
    $log = "query";
    return mysqli_query($GLOBALS['db'], $sql);
}
"""
FIX_DIFF = """diff --git a/index.php b/index.php
--- a/index.php
+++ b/index.php
@@ -3,3 +3,3 @@
 $name = $_GET['name'];
-$q = "SELECT * FROM u WHERE n='" . $name . "'";
+$q = "SELECT * FROM u WHERE n='" . mysqli_real_escape_string($db, $name) . "'";
 run_query($q);
"""


class FakeAF:
    """Just the AnalysisFramework surface linearize.py touches."""
    def __init__(self, nodes):
        self.nodes = {n["id"]: n for n in nodes}
        self.fig_step = self
        self.code_step = self

    def get_belong_file(self, node):
        return node.get("path")

    def get_node_code(self, node):
        return node.get("code", "")

    def get_node_itself(self, i):
        return self.nodes.get(i)

    def filter_ast_child_nodes(self, fn):
        return []


class FakeSlice:
    def __init__(self, sink, nodes, edges, witness=(), verdict="SAFE", boundary="intra"):
        self.sink = sink
        self.nodes = {n["id"]: n for n in nodes}
        self.edges = edges
        self.witness = list(witness)
        self.verdict = verdict
        self.boundary_type = boundary


def node(i, path, ln, fileid, funcid, typ="AST_VAR", code="", **kw):
    d = {"id": i, "path": path, "lineno": ln, "fileid": fileid, "funcid": funcid,
         "type": typ, "code": code}
    d.update(kw)
    return d


class Fixture:
    """Tiny two-file project: source in index.php, sink in lib.php (an include boundary)."""
    def __init__(self, root_name="p2_GHSA-abcd-efgh-ijkl_vuln_x1y2z3w4"):
        self.tmp = tempfile.mkdtemp()
        self.root = os.path.join(self.tmp, root_name).replace("\\", "/")
        os.makedirs(self.root)
        for name, text in (("index.php", INDEX_PHP), ("lib.php", LIB_PHP)):
            with open(f"{self.root}/{name}", "w", encoding="utf-8") as f:
                f.write(text)
        ix, lb = f"{self.root}/index.php", f"{self.root}/lib.php"
        self.nodes = [
            node(1, ix, 1, 100, None, "AST_TOPLEVEL", endlineno=5),
            node(2, lb, 1, 200, None, "AST_TOPLEVEL", endlineno=5),
            node(9, lb, 2, 200, 2, "AST_FUNC_DECL", name="", endlineno=5),
            node(10, lb, 4, 200, 9, "AST_CALL", "mysqli_query"),
            node(11, lb, 2, 200, 9, "AST_PARAM", "NOT_SUPPORT_FOR_AST_PARAM"),
            node(12, ix, 5, 100, 1, "AST_ARG_LIST", "NOT_SUPPORT_FOR_AST_ARG_LIST"),
            node(13, ix, 4, 100, 1, "AST_ASSIGN", "$q ="),
            node(14, ix, 4, 100, 1, "AST_BINARY_OP", "NOT_SUPPORT_FOR_AST_BINARY_OP"),
            node(15, ix, 3, 100, 1, "AST_ASSIGN", "$name = $_GET"),
        ]
        by = {n["id"]: n for n in self.nodes}
        self.af = FakeAF(self.nodes)
        edges = [
            {"src": 15, "dst": 13, "rel": "REACHES", "var": "name"},
            {"src": 14, "dst": 13, "rel": "FLOWS_TO", "var": ""},
            {"src": 13, "dst": 12, "rel": "REACHES", "var": "q"},
            {"src": 1, "dst": 12, "rel": "INCLUDE", "var": ""},
            {"src": 12, "dst": 11, "rel": "CALLS", "var": ""},
            {"src": 11, "dst": 10, "rel": "REACHES", "var": "sql"},
        ]
        self.full = FakeSlice(by[10], [by[i] for i in (10, 11, 12, 13, 14, 15)], edges,
                              witness=[15, 13, 12, 11, 10], verdict="VULNERABLE",
                              boundary="include")
        self.intra = FakeSlice(by[10], [by[i] for i in (10, 11)], edges[-1:],
                               witness=[], verdict="SAFE", boundary="intra")

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, side, patch, variants=("cross-module", "intra-file", "no-slice"), **kw):
        fake = types.ModuleType("apis.backward_slice")
        fake.run_slicing = lambda af, vt, intra_file_only=False, **k: \
            [self.intra if intra_file_only else self.full]
        sys.modules["apis.backward_slice"] = fake
        buf = io.StringIO()
        L.build_ft_dataset(self.af, 9, "CWE-89", "GHSA-abcd-efgh-ijkl", "train", buf,
                           variants=variants, side=side, patch=patch, root=self.root, **kw)
        return [json.loads(l) for l in buf.getvalue().splitlines()]


class TestPatchParse(unittest.TestCase):
    def test_rewrite_marks_both_sides(self):
        p = parse_unified_diff(FIX_DIFF)
        self.assertEqual(p.lines("pre", "index.php"), {4})
        self.assertEqual(p.lines("post", "index.php"), {4})

    def test_pure_insertion_marks_neighbours(self):
        d = "--- a/x.php\n+++ b/x.php\n@@ -10,2 +10,3 @@\n a();\n+$v = intval($v);\n b($v);\n"
        p = parse_unified_diff(d)
        self.assertEqual(p.lines("pre", "x.php"), {10, 11})
        self.assertEqual(p.lines("post", "x.php"), {10, 11, 12})

    def test_trivial_only_hunk_is_ignored(self):
        d = ("--- a/x.php\n+++ b/x.php\n@@ -1,3 +1,4 @@\n <?php\n-use A\\B;\n+use A\\C;\n"
             "+// note\n echo 1;\n")
        self.assertTrue(parse_unified_diff(d).is_empty())

    def test_new_file_and_dashes_inside_hunk(self):
        d = ("--- /dev/null\n+++ b/new.php\n@@ -0,0 +1,2 @@\n+<?php\n+$x = $_GET['a'];\n"
             "--- a/y.php\n+++ b/y.php\n@@ -5,2 +5,1 @@\n--- $x;\n keep();\n")
        p = parse_unified_diff(d)
        self.assertEqual(p.lines("post", "new.php"), {2})
        self.assertEqual(list(p.files("pre")), ["y.php"])
        self.assertEqual(p.lines("pre", "y.php"), {4, 5, 6})   # pure deletion: line + neighbours


class TestRender(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()

    def tearDown(self):
        self.fx.close()

    def test_real_source_and_tags(self):
        text = L.linearize_slice(self.fx.full, self.fx.af, "CWE-89", 9,
                                 ctx=L.RenderContext(self.fx.af, self.fx.root))
        self.assertIn("mysqli_query($GLOBALS['db'], $sql)", text)      # arguments survive
        self.assertIn("[SNK]", text)
        self.assertIn("[SRC]", text)
        self.assertIn("func=run_query", text)                          # name from source
        self.assertIn("[UNIT file=lib.php", text)
        self.assertEqual(text.count("[Ln 4]"), 2)                      # line 4 of each file once
        self.assertNotIn("NOT_SUPPORT_FOR", text)
        self.assertNotIn(self.fx.root, text)
        self.assertNotIn("_vuln_", text)

    def test_truncation_keeps_sink(self):
        long_lines = ["<?php"] + [f"$v{i} = strtoupper($v{i - 1}) . 'padding-padding';"
                                  for i in range(1, 200)] + ["mysqli_query($db, $v199);"]
        path = f"{self.fx.root}/long.php"
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(long_lines) + "\n")
        nodes = [node(1000 + i, path, i + 1, 300, None) for i in range(1, 201)]
        edges = [{"src": 1000 + i, "dst": 1000 + i + 1, "rel": "REACHES", "var": f"v{i}"}
                 for i in range(1, 200)]
        sl = FakeSlice(nodes[-1], nodes, edges, witness=[n["id"] for n in nodes])
        text = L.linearize_slice(sl, self.fx.af, "CWE-89", 9, max_chars=1500,
                                 ctx=L.RenderContext(self.fx.af, self.fx.root))
        self.assertLessEqual(len(text), 1500 + len("\n[TRUNCATED]"))
        self.assertIn("mysqli_query($db, $v199)", text)
        self.assertIn("[TRUNCATED", text)
        self.assertIn("[/SLICE]", text)

    def test_no_slice_marks_sink_line(self):
        text = L.linearize_function_text(self.fx.full.sink, self.fx.af, "CWE-89",
                                         ctx=L.RenderContext(self.fx.af, self.fx.root))
        self.assertIn("[SNK]     return mysqli_query", text)
        self.assertIn("function run_query($sql)", text)


class TestLabels(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture()
        self.patch = parse_unified_diff(FIX_DIFF)

    def tearDown(self):
        self.fx.close()

    def test_pre_fix_patch_seed_is_vulnerable_in_every_variant(self):
        rows = self.fx.build("pre", self.patch)
        self.assertEqual([r["variant"] for r in rows], list(ft_data.VARIANTS))
        self.assertEqual({r["label"] for r in rows}, {"VULNERABLE"})
        self.assertEqual({r["label_source"] for r in rows}, {"patch"})
        self.assertEqual(len({r["seed"] for r in rows}), 1)
        vis = {r["variant"]: r["patch_visible"] for r in rows}
        self.assertEqual(vis, {"cross-module": True, "intra-file": False, "no-slice": False})
        self.assertEqual({r["target"].split()[0] for r in rows}, {"verdict=VULNERABLE"})
        self.assertEqual(rows[1]["boundary"], "intra")                 # intra arm: its own
        self.assertEqual(rows[2]["boundary"], "include")               # no-slice: full slice's

    def test_post_fix_patch_seed_is_safe(self):
        rows = self.fx.build("post", self.patch)
        self.assertEqual({(r["label"], r["label_source"]) for r in rows}, {("SAFE", "patch")})

    def test_unrelated_patch_is_background(self):
        p = parse_unified_diff("--- a/other.php\n+++ b/other.php\n@@ -1,1 +1,1 @@\n-$a = 1;\n+$a = 2;\n")
        rows = self.fx.build("pre", p)
        self.assertEqual({(r["label"], r["label_source"]) for r in rows}, {("SAFE", "background")})

    def test_patch_in_sink_function_off_slice_is_ambiguous(self):
        p = parse_unified_diff('--- a/lib.php\n+++ b/lib.php\n@@ -3,1 +3,1 @@\n-    $log = "query";\n'
                               '+    $log = "q";\n')
        rows = self.fx.build("pre", p)
        self.assertEqual({r["label_source"] for r in rows}, {"ambiguous"})

    def test_no_patch_falls_back_to_slicer(self):
        rows = self.fx.build(None, None)
        self.assertEqual({r["label_source"] for r in rows}, {"slicer"})
        with self.assertRaises(SystemExit):
            ft_data.check_schema(rows)

    def test_corpus_stats_accepts_generated_rows(self):
        rows = self.fx.build("pre", self.patch) + self.fx.build("post", self.patch)
        path = os.path.join(self.fx.tmp, "c.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(json.dumps(r) for r in rows) + "\n")
        out = io.StringIO()
        old, sys.stdout = sys.stdout, out
        try:
            code = corpus_stats.main(path)
        finally:
            sys.stdout = old
        self.assertEqual(code, 0, out.getvalue())


GUARD_PRE = """<?php
function find($q, $rules) {
    $op = 'eq'; // if ($q) { return; }
    foreach ($rules as $rule) {
        $q->where($rule['field']);
    }
}
"""
GUARD_POST = GUARD_PRE.replace("""as $rule) {
""", """as $rule) {
        if (!allowed($rule['field'])) {
            throw new Exception('Unknown {attribute');
        }
""")
GUARD_DIFF = """--- a/g.php
+++ b/g.php
@@ -4,2 +4,5 @@
     foreach ($rules as $rule) {
+        if (!allowed($rule['field'])) {
+            throw new Exception('Unknown {attribute');
+        }
         $q->where($rule['field']);
"""


class TestGuards(unittest.TestCase):
    """The most common fix shape: an inserted early-exit check (358 of 977 fixes)."""

    def build(self, side, **kw):
        fx = Fixture()
        self.addCleanup(fx.close)
        path = f"{fx.root}/g.php"
        with open(path, "w", encoding="utf-8") as f:
            f.write(GUARD_PRE if side == "pre" else GUARD_POST)
        sink_ln = 5 if side == "pre" else 8
        fn = node(50, path, 2, 500, 49, "AST_FUNC_DECL", name="", endlineno=sink_ln + 2)
        loop, sink = node(51, path, 4, 500, 50), node(52, path, sink_ln, 500, 50, "AST_CALL")
        fx.af.nodes.update({50: fn, 51: loop, 52: sink})
        edges = [{"src": 51, "dst": 52, "rel": "REACHES", "var": "rule"}]
        fx.full = fx.intra = FakeSlice(sink, [loop, sink], edges, witness=[51, 52])
        return fx.build(side, parse_unified_diff(GUARD_DIFF), **kw)

    def test_scanner(self):
        self.assertEqual(find_guards(GUARD_PRE), [])               # the commented-out if
        g, = find_guards(GUARD_POST)
        self.assertEqual((g.start, g.end, g.scope_end), (5, 7, 9))
        self.assertEqual(g.variables, {"$rule"})

    def test_guard_only_protects_its_own_block_and_variables(self):
        src = "<?php\nif ($a) {\n  if (!$x) return;\n  f($x);\n}\ng($x);\n"
        gs = find_guards(src)
        self.assertEqual(len(guards_for(gs, 4, {"$x"})), 1)
        self.assertEqual(guards_for(gs, 6, {"$x"}), [])            # block already closed
        self.assertEqual(guards_for(gs, 4, {"$y"}), [])            # unrelated variable

    def test_both_sides_are_patch_tied(self):
        pre, post = self.build("pre"), self.build("post")
        self.assertEqual({(r["label"], r["label_source"]) for r in pre}, {("VULNERABLE", "patch")})
        self.assertEqual({(r["label"], r["label_source"]) for r in post}, {("SAFE", "patch")})

    def test_fix_is_visible_in_slice_variants(self):
        pre, post = self.build("pre"), self.build("post")
        for a, b in zip(pre, post):
            self.assertNotIn("allowed(", a["prompt"])
            self.assertIn("if (!allowed($rule['field'])) { throw new", " ".join(b["prompt"].replace("⟦t⟧", "").split()))
        self.assertIn("[GRD]", post[0]["prompt"])
        self.assertLess(post[0]["prompt"].index("allowed("), post[0]["prompt"].index("->where("))
        self.assertNotIn("allowed(", self.build("post", include_guards=False)[0]["prompt"])


class TestCorpusStats(unittest.TestCase):
    def test_empty_corpus_fails_cleanly(self):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        old, sys.stdout = sys.stdout, io.StringIO()
        try:
            self.assertEqual(corpus_stats.main(path), 1)
        finally:
            sys.stdout = old
            os.remove(path)


class TestTrainerData(unittest.TestCase):
    def rows(self):
        out = []
        for k in range(30):
            lab = "VULNERABLE" if k < 2 else "SAFE"
            src = "patch" if k < 4 else "background"
            for v in ft_data.VARIANTS:
                out.append({"id": f"S{k % 3}", "seed": f"pre:{k}", "variant": v, "label": lab,
                            "label_source": src, "split": "train"})
        return out

    def test_downsample_is_seed_paired(self):
        kept = ft_data.downsample(self.rows(), neg_ratio=4, seed=1)
        seeds = {ft_data.seed_key(r) for r in kept}
        self.assertEqual(len(seeds), 10)                         # 2 pos + 4x2 neg (2 patch + 6 bg)
        self.assertEqual(len(kept), 3 * len(seeds))
        self.assertEqual(ft_data.parity(kept)["unpaired_seeds"], 0)
        self.assertEqual(sum(1 for r in kept if r["label"] == "VULNERABLE"), 6)

    def test_fit_ids_keeps_target(self):
        p, t = ft_data.fit_ids(list(range(5000)), [7, 8, 9], max_len=100)
        self.assertEqual(len(p) + len(t), 100)
        self.assertEqual(t, [7, 8, 9])
        self.assertEqual(p[:3], [0, 1, 2])                       # head kept
        self.assertEqual(p[-1], 4999)                            # tail kept

    def test_v1_schema_rejected(self):
        with self.assertRaises(SystemExit):
            ft_data.check_schema([{"id": "x", "label": "SAFE"}])


if __name__ == "__main__":
    unittest.main()
