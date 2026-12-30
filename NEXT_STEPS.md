# NEXT STEPS — trạng thái thật & việc kế tiếp (cập nhật 2026-12-30)

> Nếu mở phiên Claude Code mới, đọc file này TRƯỚC `HANDOFF.md` (HANDOFF đã lỗi thời).

## Đang ở đâu (GĐ2 — phải sinh lại corpus)
- ✅ Pipeline B2 (backward_slice) + B3 (linearize) đã chạy thật trên E-CPG sống (THREATS §1–9).
- ❌ **Corpus v1 (`build/ft_dataset.jsonl.gz`) KHÔNG dùng được để train/đánh giá**: nhãn là kết luận
  của chính slicer, không phải ground truth CVE (code đã vá vẫn 99 VULNERABLE vs 111 trước vá),
  prompt lộ đường dẫn `_vuln_/_fixed_`, mất tham số hàm, cắt mất target. Chi tiết: **THREATS §10**.
  Giữ lại chỉ để làm provenance; trainer từ chối file này.
- ✅ **Corpus v2 đã code xong + có unit test** (21/21 pass, `build/tests/test_corpus_v2.py`):
  nhãn từ `fix.diff` (`api-framework/apis/patch_label.py`), hiển thị code gốc, không lộ đường dẫn,
  cắt prompt giữ sink/target, giảm mẫu SAFE khi train. Ghi ra file MỚI `build/ft_dataset_v2.jsonl`.
- ✅ Script GPU đã chạy thử end-to-end trên Colab T4 (train/eval/lưu adapter; fp16 ~0,8 s/dòng,
  adapter 71 MB). Kaggle đã xác minh tài khoản → dùng `build/qlora_kaggle.ipynb`.
- 📌 Số "intra 104 vs cross 210" là thống kê của slicer, **không** phải bằng chứng cho giả thuyết.

## Việc kế tiếp

### Bước 1 — trên máy ảo Linux: sinh corpus v2 (cả 3 split)
```bash
cd ~/thesis/Master-Thesis && git pull && . .venv/bin/activate
# 0) chạy unit test (không cần Neo4j)
python -m unittest discover -s build/tests
# 1) đo kích thước PHP từng repo (chỉ git checkout, không build E-CPG) để chọn ngưỡng
python build/run_phase2.py --measure-only --split test
#    -> kết quả 2026-12-30: completed lớn nhất 10054 KB, retired nhỏ nhất 502 KB (2 nhóm chồng nhau:
#       có mẫu bị loại vì lỗi khác, không phải vì to). Chọn N = 10240 (10 MB): giữ mọi repo v1 đã chạy được.
# 1b) xoá kết quả chạy thử cũ (sinh trước khi có dòng [GRD]) để không trộn hai kiểu prompt
rm -f build/ft_dataset_v2.jsonl build/phase2_state_v2.json
# 2) thử ĐÚNG 1 mẫu rồi kiểm tra corpus
#    (repo nhỏ, ở v1 có 8 lát cắt đi qua dòng được vá -> kiểm tra được nhãn mới)
python build/run_phase2.py --split test --max-php-kb N --ids GHSA-7mg5-rw39-q67f
python build/corpus_stats.py build/ft_dataset_v2.jsonl        # phải in "OK: ..."
#    -> dòng "test  patch pre=.. post=.." phải > 0 ở CẢ HAI phía (lần đầu post=0 vì slice không
#       chứa đoạn kiểm tra mà bản vá chèn thêm; đã sửa bằng guard [GRD], THREATS §10)
# 3) chạy hết (resume được; mẫu quá lớn ghi vào phase2_out_of_scope_v2.json)
python build/run_phase2.py --split all --max-php-kb N
python build/corpus_stats.py build/ft_dataset_v2.jsonl
gzip -kf build/ft_dataset_v2.jsonl
git add build/ft_dataset_v2.jsonl.gz build/phase2_*_v2.json build/phase2_php_kb.json build/phase2_attempts.json
git commit -m "Add corpus v2 (fix-derived labels)" && git push
```
Watchdog cron (`build/resume_after_reboot.sh`) giờ **chỉ chạy khi bạn bật**: sau bước 2, ghi ngưỡng
vào file `echo N > build/phase2_max_kb`. Không có file đó, watchdog không tự khởi động batch.

Kỳ vọng: số CVE có mẫu dương sẽ **ít** (cỡ vài chục mỗi split), vì chỉ seed có lát cắt đi qua
dòng được vá mới là `patch`. `corpus_stats.py` in con số này — xem trước khi train.

### Bước 2 — trên Kaggle (GPU T4): train + đánh giá
Upload `build/qlora_kaggle.ipynb` → Accelerator **GPU T4 x2**, Internet **On** → **Save & Run All**.
Notebook kiểm tra corpus trước, rồi train 1.5B trên 1 GPU, lưu `/kaggle/working/out/`
(`adapter/`, `metrics.json`, `scores.jsonl`).
- **Số chính = scope `patch`** (pre-fix VULNERABLE vs post-fix SAFE). Mốc GĐ2: `cross-module` thắng
  `intra-file` và `no-slice` ở scope này.
- Scope `all` (thêm seed nền, tỉ lệ dương rất thấp): báo PR-AUC + cột `pos`, không báo accuracy.
- Báo `patch_visible` theo variant (THREATS §10, mục 3).

### Bước 3 — GĐ3 (ablation / robustness / so sánh)
Theo `build/PHASE3_PLAN.md`: cờ `disable_include`/`disable_inherit` (backward_slice), `include_edges`
(linearize); `build/perturb.py`; so sánh RealVul/VulEye/DeepTective/PHPJoy-static qua `build/eval_external.py`.

## Quyết định phạm vi — ĐÃ CHỐT: (b) small/medium PHP projects
Repo lớn bị loại *có chủ đích* bằng `--max-php-kb` (a-priori, trước khi build E-CPG). Trong luận văn:
kết quả áp dụng cho dự án PHP nhỏ/vừa; báo ngưỡng KB đã dùng + số mẫu in-scope / out-of-scope.

---

## Prompt tiếp quản (dán vào Claude Code trên Linux, trong thư mục repo)

```
Đọc NEXT_STEPS.md và build/THREATS_TO_VALIDITY.md (đặc biệt §10). Corpus v1 có nhãn vòng tròn
và đã bị thay bằng corpus v2 (code xong, chưa chạy trên E-CPG thật). Nhiệm vụ:

1. `python -m unittest discover -s build/tests` phải pass.
2. `python build/run_phase2.py --measure-only --split test`, đề xuất ngưỡng --max-php-kb từ bảng
   (giữa repo v1 đã xong và repo bị retired), giải thích lựa chọn.
3. `python build/run_phase2.py --split test --max-php-kb <N> --ids GHSA-7mg5-rw39-q67f`, rồi
   `python build/corpus_stats.py build/ft_dataset_v2.jsonl`. Đọc vài prompt thật: code gốc có
   tham số, không có /tmp/p2, nhãn patch/background hợp lý. Sửa nếu API thật khác (# VERIFY).
   DỪNG cho tôi duyệt trước khi chạy toàn bộ.
4. Sau khi tôi duyệt: chạy --split all, corpus_stats, gzip, báo số CVE có mẫu dương theo split.

Quy tắc: chạy từ gốc repo với `. .venv/bin/activate`; báo cáo diff mọi thay đổi code; không
commit/push nếu tôi chưa yêu cầu.
```
