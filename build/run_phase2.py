#!/usr/bin/env python3
"""
Phase-2 batch driver: dataset -> ft_dataset_v2.jsonl (Linux/WSL, needs the E-CPG toolchain).

For every dataset sample it does, for BOTH the vulnerable (fix^1, side="pre") and fixed
(fix, side="post") checkout, exactly what build/SMOKE_TEST.md §8 does by hand:
    git checkout  ->  build E-CPG (Parser.php + phpast2cpg.jar)  ->  import+start Neo4j
    ->  run_slicing + build_ft_dataset  ->  stop Neo4j  ->  clean.
Labels come from the sample's fix.diff (apis/patch_label.py), not from the slicer verdict --
see build/THREATS_TO_VALIDITY.md §10. Resumable via a checkpoint file.

    cd phpjoy_release && . .venv/bin/activate
    python build/run_phase2.py --measure-only --split test     # PHP size of each repo, no E-CPG
    python build/run_phase2.py --split test --max-php-kb N --limit 1   # validate on one sample
    python build/run_phase2.py --split all --max-php-kb N             # then everything
    python build/corpus_stats.py build/ft_dataset_v2.jsonl            # check the corpus

Corpus v2 writes to NEW files (ft_dataset_v2.jsonl, phase2_state_v2.json, ...), so the v1
run's checkpoint does not make it skip samples. phase2_attempts.json is shared on purpose:
samples that crashed the toolchain 3 times in v1 stay retired (delete the file to retry them).
"""
import argparse, io, json, os, shutil, signal, subprocess, sys, time, tempfile
from pathlib import Path

PIPELINE_TIMEOUT_S = 600    # wall-clock budget for run_pipeline() per checkout (vuln/fixed)
JVM_HEAP_MB = 2000          # max heap for phpast2cpg.jar (default ~950MB OOM-ed on big repos;
                            # kept under total RAM so the OS OOM-killer doesn't fire instead)

ROOT = Path(__file__).resolve().parent.parent            # phpjoy_release/
PHPJOY = ROOT / "phpjoy"
TUT = ROOT / "tutorial"
DS = ROOT / "build" / "dataset_xmodule"
sys.path.append(str(ROOT / "api-framework"))

# CWE -> PHPJoy vuln_type id (invert VULN_TYPE_ID_TO_STRING). Unmapped -> ALL_SINK(1).
CWE_TO_VT = {
    "CWE-79": 10, "CWE-89": 9, "CWE-78": 4, "CWE-94": 3, "CWE-95": 3, "CWE-22": 5, "CWE-73": 5,
    "CWE-98": 7, "CWE-434": 6, "CWE-502": 8, "CWE-918": 11, "CWE-601": 13, "CWE-74": 1,
    "CWE-611": 1, "CWE-1336": 1, "CWE-90": 1,
}
DB, BOLT, HTTP = "example", 17473, 17474


def sh(cmd, cwd=None, check=True, timeout=1800):
    print("  $", " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, cwd=cwd, check=check, timeout=timeout)


def prepare_checkout(repo, sha, want, workdir):
    """Shallow-fetch <sha> + parent, check out `want` (sha or sha^1) into workdir."""
    workdir.mkdir(parents=True, exist_ok=True)
    sh(["git", "init", "-q"], cwd=workdir)
    sh(["git", "remote", "add", "origin", f"https://github.com/{repo}.git"], cwd=workdir, check=False)
    sh(["git", "fetch", "--depth", "2", "origin", sha], cwd=workdir)
    sh(["git", "checkout", "-q", want], cwd=workdir)


def build_ecpg(project_dir):
    # Confirmed on the live toolchain: Parser.php writes nodes.csv/rels.csv/predefined.csv
    # into PHPJOY cwd. phpast2cpg.jar needs the exact args from phpjoy/phpast2cpg.sh
    # (-m strict -p predefined.csv) to resolve built-in/CHG call mappings; it then emits
    # cpg_edges.csv/fake_nodes.csv/fake_rels.csv, which neo4j-admin-import.sh expects.
    sh(["php", "php2ast/src/Parser.php", str(project_dir)], cwd=PHPJOY)
    # -Xmx: the JVM default max heap is ~1/4 of RAM (~950MB on this 3.9GB box), which
    # OOM-ed on every large repo (was the single biggest batch failure cause). Neo4j is
    # stopped while this runs, so the headroom is available to the CPG builder.
    sh(["java", f"-Xmx{JVM_HEAP_MB}m", "-jar", "phpast2cpg.jar", "-n", "nodes.csv", "-e", "rels.csv",
        "-m", "strict", "-p", "predefined.csv"], cwd=PHPJOY)


def neo4j(cmd):
    sh(["bash", str(ROOT / DB / "bin" / "neo4j"), cmd], cwd=ROOT, check=False)


def import_and_start():
    neo4j("stop")
    shutil.rmtree(ROOT / DB, ignore_errors=True)          # ADJUST: fresh db each import
    sh(["bash", "./neo4j-admin-import.sh", DB, str(BOLT), str(HTTP)], cwd=PHPJOY)  # ADJUST args
    neo4j("start")
    # wait for the http port
    for _ in range(60):
        try:
            import socket
            with socket.create_connection(("127.0.0.1", HTTP), timeout=1):
                return
        except OSError:
            time.sleep(2)
    raise TimeoutError("Neo4j did not come up")


class PipelineTimeout(BaseException):
    """Deliberately NOT an Exception subclass: backward_slice.py has several broad
    `except Exception:` blocks (defensive against live-graph API mismatches) that would
    otherwise silently swallow this signal-raised timeout instead of letting it propagate."""
    pass


def _alarm_handler(signum, frame):
    raise PipelineTimeout(f"run_pipeline exceeded {PIPELINE_TIMEOUT_S}s")


def run_pipeline(cwe, sample_id, split, out_fp, side, patch, root):
    from apis.analysis_framework import AnalysisFramework
    from apis.cache.thread_pool import BasicCacheGraph
    from apis.linearize import build_ft_dataset
    config = json.load(open(TUT / "neo4j_configure_map.json"))[DB]
    af = AnalysisFramework.from_dict(config, cache_graph=BasicCacheGraph())
    vt = CWE_TO_VT.get(cwe, 1)
    # A minority of real samples trigger a pathologically expensive Cypher query (observed:
    # an unbounded variable-length PARENT_OF path over a huge subtree in a large codebase like
    # magento/magento2) that can block indefinitely with no exception ever raised. The `sh()`
    # subprocess calls (git/php/java) already have a timeout, but this pure-Python traversal
    # doesn't -- bound it so one bad sample can't stall the whole batch forever.
    old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
    signal.alarm(PIPELINE_TIMEOUT_S)
    try:
        return build_ft_dataset(af, vt, cwe, sample_id, split, out_fp,
                                side=side, patch=patch, root=str(root))
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


class OutOfScope(Exception):
    """Sample deliberately excluded a-priori -- NOT a failure. Either the small/medium-project
    size gate (THREATS §3) or a fix.diff with no usable changed line (no ground truth, §10).
    Recorded separately so 'declared out of scope' is distinct from 'crashed on this hardware'."""
    pass


def _php_source_kb(root: Path) -> int:
    """Total size (KB) of .php source under a checkout -- a cheap a-priori proxy for E-CPG
    build cost, measured before the expensive parse so large repos are skipped, not OOM-ed."""
    total = 0
    for p in root.rglob("*.php"):
        if ".git" in p.parts:
            continue
        try:
            total += p.stat().st_size
        except OSError:
            pass
    return total // 1024


def _fix_diff(sample) -> Path:
    p = DS / sample["cwe"] / sample["id"] / "fix.diff"
    if p.exists():
        return p
    hits = list(DS.glob(f"*/{sample['id']}/fix.diff"))
    return hits[0] if hits else p


def _load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _dump_json(obj, path):
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=0, sort_keys=True)
    os.replace(tmp, path)


def process(sample, split, out_fp, max_php_kb, kb_log, kb_path):
    from apis.patch_label import load_patch
    repo, sha, cwe, sid = sample["repo"], sample["fix_commit"], sample["cwe"], sample["id"]
    patch = load_patch(_fix_diff(sample))
    if patch is None or patch.is_empty():
        raise OutOfScope("fix.diff missing or has no substantive changed line (no ground truth)")
    if max_php_kb and kb_log.get(sid, 0) > max_php_kb:   # measured earlier: skip the checkout
        raise OutOfScope(f"{kb_log[sid]} KB PHP > {max_php_kb} KB gate (large project)")
    # Rows of BOTH checkouts are buffered and written together: a sample whose second checkout
    # fails leaves no half (pre-only) rows behind, and a retry cannot duplicate them (THREATS §5).
    buf = io.StringIO()
    for want, side in ((f"{sha}^1", "pre"), (sha, "post")):
        # neutral prefix: the checkout path must not reveal the side (v1 leaked _vuln_/_fixed_)
        work = Path(tempfile.mkdtemp(prefix="p2_"))
        try:
            print(f"[{sid}] {side}: {repo}@{want}")
            prepare_checkout(repo, sha, want, work)
            if side == "pre":
                kb_log[sid] = _php_source_kb(work)
                _dump_json(kb_log, kb_path)
                if max_php_kb and kb_log[sid] > max_php_kb:   # small/medium scope gate
                    raise OutOfScope(f"{kb_log[sid]} KB PHP > {max_php_kb} KB gate (large project)")
            build_ecpg(work)
            import_and_start()
            n = run_pipeline(cwe, sid, split, buf, side, patch, work)
            print(f"   -> {n} rows ({side})")
        finally:
            neo4j("stop")
            shutil.rmtree(work, ignore_errors=True)
            for f in ("nodes.csv", "rels.csv", "cpg_edges.csv"):
                (PHPJOY / f).unlink(missing_ok=True)
    out_fp.write(buf.getvalue())
    out_fp.flush()


def _single_instance():
    """Refuse to start while another batch runs. All runs share phpjoy/nodes.csv and one Neo4j
    directory, so two at once can slice the wrong repository's graph without any error. The
    kernel drops the lock when the process ends, even after a kill, so it never goes stale."""
    import fcntl                                     # Linux only, like the toolchain itself
    fp = open(ROOT / "build" / ".run_phase2.lock", "w")
    try:
        fcntl.flock(fp, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise SystemExit("another run_phase2.py is already running; wait for it, or stop it with: "
                         "pkill -f run_phase2.py")
    return fp                                        # the caller keeps it open


def measure(index, id2split, kb_log, kb_path, v1_done, retired):
    """Check out each sample's vulnerable commit and record its PHP size only (no E-CPG), so
    --max-php-kb can be chosen from data: it should separate the repos the v1 run completed
    from the ones it retired."""
    for s in index:
        sid = s["id"]
        if sid not in kb_log:
            work = Path(tempfile.mkdtemp(prefix="p2m_"))
            try:
                prepare_checkout(s["repo"], s["fix_commit"], f"{s['fix_commit']}^1", work)
                kb_log[sid] = _php_source_kb(work)
                _dump_json(kb_log, kb_path)
            except Exception as e:                   # keep going; report it at the end
                print(f"   !! {sid}: {e}", flush=True)
            finally:
                shutil.rmtree(work, ignore_errors=True)
    rows = []
    for s in index:
        if s["id"] in kb_log:
            st = "completed" if s["id"] in v1_done else "retired" if s["id"] in retired else "-"
            rows.append((kb_log[s["id"]], st, s["id"], s["repo"], id2split.get(s["id"])))
    rows.sort()
    print(f"\n{'KB':>8s}  {'v1 status':9s}  {'id':22s}  repo")
    for kb, st, sid, repo, sp in rows:
        print(f"{kb:8d}  {st:9s}  {sid:22s}  {repo} ({sp})")
    done_kb = [r[0] for r in rows if r[1] == "completed"]
    ret_kb = [r[0] for r in rows if r[1] == "retired"]
    if done_kb and ret_kb:
        print(f"\nlargest completed: {max(done_kb)} KB | smallest retired: {min(ret_kb)} KB")
        print("Pick --max-php-kb between the bulk of the completed and retired sizes; retirements "
              "below it were crashes (e.g. PHP 8 syntax), not size, and stay as failures.")
    print(f"sizes saved to {kb_path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "build" / "ft_dataset_v2.jsonl"))
    ap.add_argument("--state", default=str(ROOT / "build" / "phase2_state_v2.json"))
    ap.add_argument("--attempts", default=str(ROOT / "build" / "phase2_attempts.json"),
                    help="per-sample failure counter, used to retire permanent blockers")
    ap.add_argument("--max-attempts", type=int, default=3,
                    help="stop retrying a sample after this many failures (0 = never retire)")
    ap.add_argument("--done-flag", default=str(ROOT / "build" / "phase2_complete_v2.json"),
                    help="sentinel written when no reachable samples remain")
    ap.add_argument("--max-php-kb", type=int, default=0,
                    help="small/medium scope gate (thesis scope = small/medium PHP projects): "
                         "skip a sample whose checkout has more than this many KB of .php source, "
                         "measured BEFORE the E-CPG build so large repos are excluded by design "
                         "rather than after they OOM. 0 = no gate. Choose it with --measure-only.")
    ap.add_argument("--scope-file", default=str(ROOT / "build" / "phase2_out_of_scope_v2.json"),
                    help="records sample ids excluded a-priori, with the reason")
    ap.add_argument("--kb-file", default=str(ROOT / "build" / "phase2_php_kb.json"),
                    help="PHP source size (KB) per sample, measured at checkout")
    ap.add_argument("--v1-state", default=str(ROOT / "build" / "phase2_state.json"),
                    help="v1 checkpoint, only used by --measure-only to label sizes")
    ap.add_argument("--split", choices=["train", "val", "test", "all"], default="all")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--ids", default="",
                    help="comma-separated sample ids to process (e.g. a small known-good trial)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--measure-only", action="store_true",
                    help="only record each sample's PHP size (no E-CPG), then print a table")
    args = ap.parse_args()

    # utf-8-sig: index.json/splits.json were generated by PowerShell (.ps1 scripts) and
    # carry a UTF-8 BOM that plain utf-8 decoding rejects.
    index = json.load(open(DS / "index.json", encoding="utf-8-sig"))
    splits = json.load(open(DS / "splits.json", encoding="utf-8-sig"))["splits"]
    id2split = {i: s for s in ("train", "val", "test") for i in splits[s]["ids"]}
    if args.split != "all":
        index = [s for s in index if id2split.get(s["id"]) == args.split]
    if args.ids:
        want = {i.strip() for i in args.ids.split(",") if i.strip()}
        missing = want - {s["id"] for s in index}
        if missing:
            raise SystemExit(f"not in split={args.split}: {sorted(missing)}")
        index = [s for s in index if s["id"] in want]

    # before reading the state files, so a second run cannot act on a stale copy of them
    lock = None if args.dry_run or args.measure_only else _single_instance()  # noqa: F841

    done = set(_load_json(args.state, []))
    # Persistent per-sample attempt counter. Some samples can never succeed on this hardware
    # (e.g. magento/magento2 OOMs phpast2cpg.jar every time) but every restart would re-clone
    # and re-parse them from scratch -- one blocker burned ~20min per restart, 40 times over.
    # Retire a sample after MAX_ATTEMPTS so the batch spends its time on reachable work.
    attempts = _load_json(args.attempts, {})
    retired = ({i for i, n in attempts.items() if n >= args.max_attempts}
               if args.max_attempts > 0 else set())
    kb_log = _load_json(args.kb_file, {})

    if args.measure_only:
        todo = index[:args.limit] if args.limit else index
        measure(todo, id2split, kb_log, args.kb_file, set(_load_json(args.v1_state, [])), retired)
        return

    scope = _load_json(args.scope_file, {})
    if isinstance(scope, list):                      # older format: a bare list of ids
        scope = {i: "size gate" for i in scope}
    todo = [s for s in index if s["id"] not in done and s["id"] not in retired
            and s["id"] not in scope]
    if args.limit:
        todo = todo[:args.limit]
    print(f"{len(todo)} sample(s) to process (split={args.split}, already done={len(done)}, "
          f"retired after {args.max_attempts} failed attempts={len(retired)}, "
          f"out of scope={len(scope)}, size gate={args.max_php_kb or 'off'} KB)")

    if args.dry_run:
        for s in todo[:20]:
            print(f"  would process {s['id']} {s['cwe']} {s['repo']}@{s['fix_commit']} "
                  f"vt={CWE_TO_VT.get(s['cwe'],1)} split={id2split.get(s['id'])}")
        return

    with open(args.out, "a", encoding="utf-8") as out_fp:
        for s in todo:
            try:
                process(s, id2split.get(s["id"], "train"), out_fp, args.max_php_kb,
                        kb_log, args.kb_file)
                done.add(s["id"])
                _dump_json(sorted(done), args.state)
            except OutOfScope as e:                       # declared out of scope, not a failure
                scope[s["id"]] = str(e)
                _dump_json(scope, args.scope_file)
                print(f"   -- {s['id']} out of scope: {e}", flush=True)
            except (Exception, PipelineTimeout) as e:     # keep going; one bad repo shouldn't stop the batch
                attempts[s["id"]] = attempts.get(s["id"], 0) + 1
                _dump_json(attempts, args.attempts)
                retire = " (RETIRED, will not retry)" if attempts[s["id"]] >= args.max_attempts else ""
                print(f"   !! {s['id']} failed (attempt {attempts[s['id']]}){retire}: {e}",
                      flush=True)

    # Nothing reachable left? Drop a sentinel so the cron watchdog stops respawning us.
    # (It must not infer this from the log: that file is append-only across every run, so a
    # "done." line from an earlier pass would disable the watchdog forever.)
    # Out-of-scope samples count as settled; v1 forgot them, so a gated run never "finished".
    remaining = [s for s in index
                 if s["id"] not in done and s["id"] not in scope
                 and not (args.max_attempts > 0 and attempts.get(s["id"], 0) >= args.max_attempts)]
    if args.limit or args.ids:                       # partial run: never write the sentinel
        print(f"trial run finished -> {args.out} (run without --limit/--ids to continue)", flush=True)
    elif remaining:
        print(f"stopping with {len(remaining)} sample(s) still pending -> {args.out}", flush=True)
    else:
        Path(args.done_flag).write_text(json.dumps({
            "done": len(done), "out_of_scope": len(scope),
            "retired": len({i for i, n in attempts.items()
                            if args.max_attempts > 0 and n >= args.max_attempts})}, indent=2))
        print(f"ALL DONE. ft_dataset -> {args.out}", flush=True)


if __name__ == "__main__":
    main()
