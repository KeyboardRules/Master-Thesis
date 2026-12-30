"""
Corpus-v2 helpers shared by qlora_train_eval.py and corpus_stats.py.

Pure standard library (no torch / transformers), so the data rules can be unit-tested on a
machine without a GPU stack: build/tests/test_corpus_v2.py.
"""
import gzip
import json
import random
from collections import defaultdict
from typing import Callable, Dict, List, Sequence, Tuple

VARIANTS = ("cross-module", "intra-file", "no-slice")
HEAD_TOKENS = 64       # kept from the start of an over-long prompt (system prompt + <META>)


def load_rows(fp: str) -> List[dict]:
    opener = gzip.open if str(fp).endswith(".gz") else open
    with opener(fp, "rt", encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def check_schema(rows: Sequence[dict], allow_slicer_labels: bool = False) -> None:
    """Refuse corpora whose labels are not tied to the CVE fix."""
    if not rows:
        raise SystemExit("Empty corpus.")
    if any("label_source" not in r for r in rows):
        raise SystemExit(
            "This is a corpus-v1 file: its labels are the slicer's own verdict, not the CVE "
            "ground truth (build/THREATS_TO_VALIDITY.md §10). Regenerate it with the current "
            "build/run_phase2.py, which writes build/ft_dataset_v2.jsonl.")
    if not allow_slicer_labels and any(r["label_source"] == "slicer" for r in rows):
        raise SystemExit(
            "Rows with label_source=slicer found (built without a fix.diff). They are only fit "
            "for smoke tests; pass --allow_slicer_labels to use them anyway.")


def seed_key(r: dict) -> Tuple[str, str]:
    return r["id"], r["seed"]


def downsample(rows: Sequence[dict], neg_ratio: float, seed: int = 0) -> List[dict]:
    """Keep every positive seed and every patch-tied negative seed; fill the remaining
    negative budget (neg_ratio x positives) with random background seeds.

    Sampling is per SEED, never per row, so all variants of a kept seed stay together and the
    three-way comparison remains paired. neg_ratio <= 0 keeps everything.
    """
    if neg_ratio <= 0:
        return list(rows)
    by_seed: Dict[tuple, dict] = {}
    for r in rows:
        by_seed.setdefault(seed_key(r), r)
    pos = [k for k, r in by_seed.items() if r["label"] == "VULNERABLE"]
    tied = [k for k, r in by_seed.items() if r["label"] != "VULNERABLE"
            and r.get("label_source") == "patch"]
    bg = sorted(k for k, r in by_seed.items() if r["label"] != "VULNERABLE"
                and r.get("label_source") != "patch")
    room = max(0, int(round(neg_ratio * max(len(pos), 1))) - len(tied))
    rng = random.Random(seed)
    keep = set(pos) | set(tied) | set(rng.sample(bg, min(room, len(bg))))
    return [r for r in rows if seed_key(r) in keep]


def sample_seeds(rows: Sequence[dict], n_seeds: int, seed: int = 0) -> List[dict]:
    """Random subset of seeds (all variants of each), for quick runs. n_seeds <= 0 keeps all."""
    keys = sorted({seed_key(r) for r in rows})
    if n_seeds <= 0 or n_seeds >= len(keys):
        return list(rows)
    keep = set(random.Random(seed).sample(keys, n_seeds))
    return [r for r in rows if seed_key(r) in keep]


def fit_ids(p_ids: List[int], t_ids: List[int], max_len: int,
            head: int = HEAD_TOKENS) -> Tuple[List[int], List[int]]:
    """Trim an over-long prompt from the MIDDLE so the target always survives.

    v1 cut `(prompt + target)[:max_len]`, which removed the target of every over-long row:
    those rows then had no supervised token at all.
    """
    room = max_len - len(t_ids)
    if room <= 0:
        raise ValueError("max_len is shorter than the target")
    if len(p_ids) > room:
        h = min(head, room // 4)
        p_ids = p_ids[:h] + p_ids[len(p_ids) - (room - h):]
    return p_ids, t_ids


def encode_pair(encode: Callable[[str], List[int]], prompt: str, target: str,
                max_len: int) -> Tuple[List[int], List[int]]:
    return fit_ids(encode(prompt), encode(target), max_len)


def parity(rows: Sequence[dict]) -> Dict[str, int]:
    """Seeds that are missing at least one of the variants present in the file."""
    present = {r["variant"] for r in rows}
    per = defaultdict(set)
    for r in rows:
        per[seed_key(r)].add(r["variant"])
    bad = sum(1 for v in per.values() if v != present)
    return {"seeds": len(per), "unpaired_seeds": bad}
