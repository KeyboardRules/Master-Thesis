#!/usr/bin/env python3
"""
Sanity report for a corpus-v2 file (build/ft_dataset_v2.jsonl[.gz]). Run it after
`run_phase2.py --limit 1` and again after the full batch, BEFORE spending GPU time.

    python build/corpus_stats.py build/ft_dataset_v2.jsonl

Exit code 1 on a hard failure: v1 schema, a checkout path or side tag leaking into a prompt,
seeds missing a variant, or a seed whose variants disagree on the label.
"""
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ft_data  # noqa: E402

# hard leak: the v1 checkout directory (/tmp/p2_<id>_<vuln|fixed>_<random>/)
LEAK = re.compile(r"/tmp/p2|p2_GHSA-|_(?:vuln|fixed)_[a-z0-9_]{8}/")
# soft: an advisory id in the code itself (e.g. a "fix for CVE-..." comment in post-fix code)
ADVISORY = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,}")


def main(fp: str) -> int:
    rows = ft_data.load_rows(fp)
    if not rows:
        print("FAIL: empty corpus -- no sample produced a row (see the run_phase2.py output)")
        return 1
    fail = []
    if any("label_source" not in r for r in rows):
        print("FAIL: corpus-v1 rows (no label_source) -- regenerate with run_phase2.py")
        return 1

    print(f"rows: {len(rows)}   samples: {len({r['id'] for r in rows})}")
    print("\nrows by split x variant:")
    for sp in ("train", "val", "test"):
        c = Counter(r["variant"] for r in rows if r["split"] == sp)
        if c:
            print(f"  {sp:5s} " + "  ".join(f"{v}={c[v]}" for v in ft_data.VARIANTS))

    # one record per seed (the label is shared by its variants)
    seeds = {}
    labels_per_seed = defaultdict(set)
    for r in rows:
        seeds.setdefault(ft_data.seed_key(r), r)
        labels_per_seed[ft_data.seed_key(r)].add(r["label"])
    conflict = [k for k, v in labels_per_seed.items() if len(v) > 1]
    if conflict:
        fail.append(f"{len(conflict)} seeds have variants with different labels")

    print("\nseeds by split x label_source (pre-fix / post-fix):")
    for sp in ("train", "val", "test"):
        part = [r for r in seeds.values() if r["split"] == sp]
        if not part:
            continue
        c = Counter((r["label_source"], r.get("side")) for r in part)
        pos = [r for r in part if r["label"] == "VULNERABLE"]
        print(f"  {sp:5s} patch pre={c[('patch', 'pre')]} post={c[('patch', 'post')]}  "
              f"ambiguous={c[('ambiguous', 'pre')] + c[('ambiguous', 'post')]}  "
              f"background={c[('background', 'pre')] + c[('background', 'post')]}  "
              f"| VULNERABLE seeds={len(pos)} from {len({r['id'] for r in pos})} CVEs")

    patch_rows = [r for r in rows if r["label_source"] == "patch"]
    if patch_rows:
        print("\npatch line visible in the prompt (rows tied to the fix):")
        for v in ft_data.VARIANTS:
            part = [r for r in patch_rows if r["variant"] == v]
            if part:
                vis = sum(1 for r in part if r.get("patch_visible"))
                print(f"  {v:12s} {vis}/{len(part)} ({100 * vis / len(part):.0f}%)")

    # A CVE with only one side cannot test "does the model notice the fix?"
    sides = defaultdict(set)
    for r in seeds.values():
        if r["label_source"] == "patch":
            sides[(r["split"], r["id"])].add(r.get("side"))
    if sides:
        print("\nCVEs with patch-tied seeds on both sides / pre only / post only:")
        for sp in ("train", "val", "test"):
            v = [s for (x, _), s in sides.items() if x == sp]
            if v:
                print(f"  {sp:5s} {sum(len(s) == 2 for s in v)} / {sum(s == {'pre'} for s in v)}"
                      f" / {sum(s == {'post'} for s in v)}")

    # identical text, different label: irreducible error, worth knowing per variant. Line
    # numbers are ignored: a fix shifts them, but the shift says nothing about safety.
    print("\nidentical prompts carrying both labels (per variant, ignoring line numbers):")
    for v in ft_data.VARIANTS:
        lab = defaultdict(set)
        for r in rows:
            if r["variant"] == v and r["label_source"] != "ambiguous":
                lab[re.sub(r"\[Ln \d+\]", "", r["prompt"])].add(r["label"])
        both = sum(1 for s in lab.values() if len(s) > 1)
        print(f"  {v:12s} {both} of {len(lab)} distinct prompts")

    leaks = [r for r in rows if LEAK.search(r["prompt"])]
    if leaks:
        fail.append(f"{len(leaks)} prompts contain a checkout path / side tag / advisory id "
                    f"(e.g. {LEAK.search(leaks[0]['prompt']).group(0)!r} in {leaks[0]['id']})")

    adv = [r for r in rows if ADVISORY.search(r["prompt"])]
    if adv:
        print(f"\nWARNING: {len(adv)} prompts mention an advisory id in the code "
              f"(by label: {dict(Counter(r['label'] for r in adv))}); inspect before training.")

    par = ft_data.parity(rows)
    if par["unpaired_seeds"]:
        fail.append(f"{par['unpaired_seeds']} of {par['seeds']} seeds miss a variant")

    lens = sorted(len(r["prompt"]) for r in rows)
    q = lambda f: lens[min(len(lens) - 1, int(f * len(lens)))]
    print(f"\nprompt chars: median={q(0.5)} p90={q(0.9)} p99={q(0.99)} max={lens[-1]}")

    print("\n" + ("FAIL:\n  " + "\n  ".join(fail) if fail else "OK: no leak, variants paired, labels consistent"))
    return 1 if fail else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
