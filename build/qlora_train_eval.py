#!/usr/bin/env python
"""
QLoRA fine-tune + evaluation of Qwen2.5-Coder on the hybrid-linearized slices (thesis step B4).

Input : ft_dataset_v2.jsonl (from apis.linearize.build_ft_dataset via build/run_phase2.py) —
        rows: {id, cwe, boundary, variant, label(VULNERABLE|SAFE), split, prompt, target,
               side(pre|post), seed, label_source(patch|background|ambiguous), ...}
Output: a LoRA adapter, scores.jsonl (one probability per test row) and metrics.json, with
        F1 / PR-AUC broken down by variant and CWE: cross-module vs intra-file vs no-slice.

Two evaluation scopes are reported (build/THREATS_TO_VALIDITY.md §10):
  patch : seeds tied to the CVE fix only (pre-fix VULNERABLE vs post-fix SAFE) -- the headline
  all   : patch + background seeds at their natural, heavily imbalanced rate
Rows with label_source=ambiguous are dropped everywhere.

Stack: transformers + peft + bitsandbytes + datasets + sklearn (GPU required). Install:
    pip install "transformers>=4.44,<5" peft bitsandbytes datasets accelerate scikit-learn

Train:   python build/qlora_train_eval.py --data build/ft_dataset_v2.jsonl --model Qwen/Qwen2.5-Coder-1.5B-Instruct
Eval:    python build/qlora_train_eval.py --data build/ft_dataset_v2.jsonl --adapter out/adapter --eval_only
"""
import argparse, json, math, os, sys
from collections import Counter, defaultdict

import torch
from datasets import Dataset
from transformers import (AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig,
                          Trainer, TrainingArguments)
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training, PeftModel
from sklearn.metrics import average_precision_score, f1_score

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ft_data  # noqa: E402  (pure-python data rules, unit-tested in build/tests)

SPECIAL_TOKENS = ["[SLICE]", "[/SLICE]", "[EDGES]", "[/EDGES]", "[SRC]", "[SAN]", "[SNK]", "[GRD]", "⟦t⟧"]
LABELS = ("VULNERABLE", "SAFE")


# ------------------------------------------------------------------ data ------------------
def build_tokenizer(model_name):
    tok = AutoTokenizer.from_pretrained(model_name, trust_remote_code=True)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    tok.add_special_tokens({"additional_special_tokens": SPECIAL_TOKENS})
    return tok


def _encoder(tok):
    return lambda s: tok(s, add_special_tokens=False)["input_ids"]


def tokenize_completion_only(rows, tok, max_len):
    """labels = -100 on the prompt span so loss is computed only on the assistant target.
    Over-long prompts are trimmed in the middle so the target is never cut off."""
    enc = _encoder(tok)

    def _map(r):
        p_ids, t_ids = ft_data.encode_pair(enc, r["prompt"], r["target"] + tok.eos_token, max_len)
        return {"input_ids": p_ids + t_ids, "labels": [-100] * len(p_ids) + t_ids,
                "attention_mask": [1] * (len(p_ids) + len(t_ids))}
    return Dataset.from_list([_map(r) for r in rows])


class PadCollator:
    def __init__(self, tok): self.tok = tok
    def __call__(self, feats):
        m = max(len(f["input_ids"]) for f in feats)
        pad = self.tok.pad_token_id
        out = {"input_ids": [], "attention_mask": [], "labels": []}
        for f in feats:
            n = m - len(f["input_ids"])
            out["input_ids"].append(f["input_ids"] + [pad] * n)
            out["attention_mask"].append(f["attention_mask"] + [0] * n)
            out["labels"].append(f["labels"] + [-100] * n)
        return {k: torch.tensor(v) for k, v in out.items()}


# ------------------------------------------------------------------ model -----------------
def amp_dtype():
    """bf16 on Ampere+ (A100/L4/RTX30xx); fp16 on Turing/Pascal free GPUs (Colab/Kaggle T4,
    P100) which lack bf16. Auto-selected so the same script runs on a free cloud GPU."""
    # including_emulation=False: a T4 otherwise reports True and silently emulates bf16.
    if torch.cuda.is_available() and torch.cuda.is_bf16_supported(including_emulation=False):
        return torch.bfloat16
    return torch.float16


def load_base(model_name, four_bit=True):
    dt = amp_dtype()
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=dt,
                             bnb_4bit_use_double_quant=True) if four_bit else None
    model = AutoModelForCausalLM.from_pretrained(
        model_name, quantization_config=bnb, device_map="auto",
        torch_dtype=dt, trust_remote_code=True)
    return model


def add_lora(model):
    # Non-reentrant checkpointing: the reentrant variant drops the graph when the (frozen)
    # embedding output has requires_grad=False -> "element 0 of tensors does not require grad".
    model = prepare_model_for_kbit_training(
        model, gradient_checkpointing_kwargs={"use_reentrant": False})
    model.enable_input_require_grads()
    cfg = LoraConfig(
        r=16, lora_alpha=32, lora_dropout=0.05, bias="none", task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj"])
    return get_peft_model(model, cfg)


# ------------------------------------------------------------------ scoring ---------------
@torch.no_grad()
def target_logprob(model, enc, p_ids, cand_ids, device):
    """log P(cand | prompt), summed over the candidate's tokens. Only the logits that predict
    the candidate are materialised (a full 152k-vocab logit matrix OOMs a T4 on long rows)."""
    ids = torch.tensor([p_ids + cand_ids], device=device)
    k = len(cand_ids) + 1
    try:
        logits = model(ids, logits_to_keep=k).logits
    except TypeError:                                  # older transformers
        logits = model(ids).logits
    lp = torch.log_softmax(logits[0, -k:].float(), dim=-1)
    return sum(lp[i, t].item() for i, t in enumerate(cand_ids))


@torch.no_grad()
def score_rows(model, tok, rows, device, max_len):
    """P(VULNERABLE) per row. Each candidate is scored as the same 'verdict=<LABEL>' prefix the
    model was trained to emit, so training and scoring tokenise the target identically."""
    model.eval()
    enc = _encoder(tok)
    cands = [enc("verdict=" + lab) for lab in LABELS]
    longest = max(len(c) for c in cands)
    out = []
    for i, r in enumerate(rows):
        p_ids, _ = ft_data.fit_ids(enc(r["prompt"]), [0] * longest, max_len)
        lv, ls = (target_logprob(model, enc, p_ids, c, device) for c in cands)
        m = max(lv, ls)
        out.append(math.exp(lv - m) / (math.exp(lv - m) + math.exp(ls - m)))
        if (i + 1) % 500 == 0:
            print(f"  scored {i + 1}/{len(rows)}", flush=True)
    return out


def metrics(y, s):
    pos = sum(y)
    if len(set(y)) < 2:
        return {"n": len(y), "pos": pos, "pr_auc": float("nan"), "f1": float("nan")}
    return {"n": len(y), "pos": pos,
            "pr_auc": round(average_precision_score(y, s), 4),
            "f1": round(f1_score(y, [1 if x >= 0.5 else 0 for x in s]), 4)}


def report(rows, scores):
    by = defaultdict(lambda: ([], []))
    for r, s in zip(rows, scores):
        y = 1 if r["label"] == "VULNERABLE" else 0
        for key in ("ALL", f"variant:{r['variant']}", f"cwe:{r['cwe']}"):
            by[key][0].append(y); by[key][1].append(s)
    rep = {k: metrics(y, s) for k, (y, s) in by.items()}
    cwe = [k for k in rep if k.startswith("cwe:") and not math.isnan(rep[k]["f1"])]
    if cwe:
        rep["MACRO_over_CWE"] = {
            "n": len(cwe), "pos": None,
            "pr_auc": round(sum(rep[k]["pr_auc"] for k in cwe) / len(cwe), 4),
            "f1": round(sum(rep[k]["f1"] for k in cwe) / len(cwe), 4)}
    return rep


def print_report(name, rep):
    print(f"\n=== F1 / PR-AUC  [scope: {name}] ===")
    order = (["ALL", "MACRO_over_CWE"]
             + sorted(k for k in rep if k.startswith("variant:"))
             + sorted(k for k in rep if k.startswith("cwe:")))
    print(f"{'group':28s} {'n':>6s} {'pos':>5s} {'PR-AUC':>8s} {'F1':>7s}")
    for k in order:
        if k in rep:
            m = rep[k]
            print(f"{k:28s} {m['n']:>6d} {str(m['pos'] if m['pos'] is not None else '-'):>5s} "
                  f"{str(m['pr_auc']):>8s} {str(m['f1']):>7s}")


# ------------------------------------------------------------------ main ------------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="ft_dataset_v2.jsonl (or .jsonl.gz)")
    ap.add_argument("--model", default="Qwen/Qwen2.5-Coder-1.5B-Instruct")
    ap.add_argument("--output", default="out")
    ap.add_argument("--adapter", default=None, help="load an existing LoRA adapter")
    ap.add_argument("--epochs", type=float, default=3)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--batch", type=int, default=1)
    ap.add_argument("--grad_accum", type=int, default=16)
    ap.add_argument("--max_len", type=int, default=2048)
    ap.add_argument("--neg_ratio", type=float, default=4,
                    help="train/val: SAFE seeds kept per VULNERABLE seed (0 = keep all). "
                         "The test split is never downsampled.")
    ap.add_argument("--test_seeds", type=int, default=0,
                    help="score a random subset of test seeds (all variants each); 0 = all")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--eval_only", action="store_true")
    ap.add_argument("--keep_ambiguous", action="store_true")
    ap.add_argument("--allow_slicer_labels", action="store_true")
    args = ap.parse_args()

    rows = ft_data.load_rows(args.data)
    ft_data.check_schema(rows, args.allow_slicer_labels)
    if not args.keep_ambiguous:
        rows = [r for r in rows if r["label_source"] != "ambiguous"]
    tr = ft_data.downsample([r for r in rows if r["split"] == "train"], args.neg_ratio, args.seed)
    va = ft_data.downsample([r for r in rows if r["split"] == "val"], args.neg_ratio, args.seed)
    te = ft_data.sample_seeds([r for r in rows if r["split"] == "test"], args.test_seeds, args.seed)
    for name, part in (("train", tr), ("val", va), ("test", te)):
        c = Counter(r["label"] for r in part)
        print(f"{name:5s}: rows={len(part):6d}  VULNERABLE={c['VULNERABLE']:5d}  SAFE={c['SAFE']:6d}"
              f"  CVEs with a positive={len({r['id'] for r in part if r['label'] == 'VULNERABLE'})}")

    # Fail fast BEFORE loading the model.
    if not args.eval_only and not args.adapter and len(tr) == 0:
        raise SystemExit(
            "No training rows (split=='train'). Generate the train/val corpus first:\n"
            "  python build/run_phase2.py --split train --max-php-kb N\n"
            "  python build/run_phase2.py --split val --max-php-kb N\n"
            "To only score an existing adapter use --eval_only or --adapter.")
    if not args.eval_only and not args.adapter and not any(r["label"] == "VULNERABLE" for r in tr):
        raise SystemExit("The train split has no VULNERABLE row: nothing to learn.")

    # Data-hygiene guard (THREATS §2/§7): keep the three variants paired; do NOT de-duplicate.
    par = ft_data.parity(te)
    if par["unpaired_seeds"]:
        print(f"WARNING: {par['unpaired_seeds']} of {par['seeds']} test seeds miss a variant -- "
              f"the ablation is only fair on paired seeds.")

    tok = build_tokenizer(args.model)
    model = load_base(args.model)
    # Qwen2.5 pads its embedding table past the tokenizer size, so the added tokens already fit.
    # Resizing anyway makes PEFT save the full embeddings (1.9 GB adapter instead of LoRA only).
    if len(tok) > model.get_input_embeddings().weight.shape[0]:
        model.resize_token_embeddings(len(tok))

    if args.adapter:
        model = PeftModel.from_pretrained(model, args.adapter)
    elif not args.eval_only:
        model = add_lora(model)
        train_ds = tokenize_completion_only(tr, tok, args.max_len)
        val_ds = tokenize_completion_only(va, tok, args.max_len) if va else None
        targs = TrainingArguments(
            output_dir=args.output, num_train_epochs=args.epochs,
            per_device_train_batch_size=args.batch, gradient_accumulation_steps=args.grad_accum,
            # HF defaults eval batch to 8; with a ~152k vocab the logits alone OOM a 16 GB T4.
            per_device_eval_batch_size=args.batch, prediction_loss_only=True,
            learning_rate=args.lr, bf16=(amp_dtype() == torch.bfloat16),
            fp16=(amp_dtype() == torch.float16), logging_steps=10,
            save_strategy="epoch", eval_strategy=("epoch" if val_ds else "no"),
            warmup_ratio=0.03, lr_scheduler_type="cosine", report_to=[], seed=args.seed)
        Trainer(model=model, args=targs, train_dataset=train_ds, eval_dataset=val_ds,
                data_collator=PadCollator(tok)).train()
        model.save_pretrained(os.path.join(args.output, "adapter"))
        tok.save_pretrained(os.path.join(args.output, "adapter"))

    device = next(model.parameters()).device
    scores = score_rows(model, tok, te, device, args.max_len)
    os.makedirs(args.output, exist_ok=True)
    with open(os.path.join(args.output, "scores.jsonl"), "w", encoding="utf-8") as f:
        for r, s in zip(te, scores):
            rec = {k: r.get(k) for k in ("id", "seed", "variant", "side", "cwe", "label",
                                         "label_source", "patch_visible")}
            rec["p_vulnerable"] = s
            f.write(json.dumps(rec) + "\n")
    patch = [(r, s) for r, s in zip(te, scores) if r["label_source"] == "patch"]
    out = {"patch": report([r for r, _ in patch], [s for _, s in patch]) if patch else {},
           "all": report(te, scores),
           "args": vars(args)}
    for name in ("patch", "all"):
        if out[name]:
            print_report(name, out[name])
    with open(os.path.join(args.output, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, default=str)
    print("\nHeadline = scope 'patch'. Thesis claim holds iff variant:cross-module beats "
          "variant:intra-file and variant:no-slice there.")
    print(f"Saved {args.output}/scores.jsonl and {args.output}/metrics.json")


if __name__ == "__main__":
    main()
