# Nguồn gốc số liệu, bảng và hình – tài liệu chuẩn bị vấn đáp DT137

Tài liệu này trả lời câu hỏi "số này, bảng này, hình này lấy ở đâu?". Mọi mục đã được dò lại trong code. Mọi con số lấy từ lần chạy chính thức `experiments/final_20261206T061148Z` (gọi tắt là **RUN**). Riêng số liệu giữa kỳ lấy từ `experiments/final_run`.

**Mẹo khi vấn đáp:** mở PowerShell tại thư mục `DT137` và chạy lệnh dưới đây. Lệnh in lại mọi con số chính, mỗi dòng kèm tên file chứa nó, nên có thể chỉ thẳng cho thầy xem.

`python -X utf8 tools/kiem_tra_so_lieu.py`

## A. Toàn bộ quy trình trong 5 bước

| Bước | Làm gì | Code | Kết quả nằm ở |
|---|---|---|---|
| 1. Tải dữ liệu thật | Tải NVD, lịch sử NVD, EPSS, KEV, Exploit-DB, Metasploit từ trang chính thức. Ghi link, ngày tải và checksum | `tools/download_extra.py` (các hàm `step_epss`, `step_nvd`, `step_history`, `step_kev`) | `data/`, danh mục ở `data/extra/extra_manifest.csv` |
| 2. Dựng lại CVSS theo thời điểm | Phát lại từng sự kiện thay đổi của NVD theo thứ tự thời gian. Mỗi mốc T chỉ thấy những gì đã có trước T | `src/final/pit_build.py`: `replay`, `apply_change`, `state_cvss`. Công thức CVSS ở `src/final/cvss_calc.py` | trong bộ nhớ |
| 3. Tạo bộ DT137-PIT | Ghép CVSS tại T + EPSS ngày T + exploit trước T + nhãn KEV trong 90 ngày, cho 20 mốc cắt hằng tháng | `pit_build.build_panel` | `RUN/dataset/panel.csv.gz`, `cutoff_counts.csv`, `data_audit.json` |
| 4. Huấn luyện và đánh giá | Chia train/validation/test theo thời gian. Chọn tham số trên validation rồi đóng băng. Chạy test một lần. Tính bootstrap, McNemar, ổn định, ablation, hiệu chuẩn, SHAP, 4 tập dữ liệu | `src/final/evaluate_final.py`: `run` (các bước 1–12 có ghi chú trong code). Chỉ số ở `src/final/metrics_final.py` | `RUN/results/*.csv` |
| 5. Xuất bảng và hình | Vẽ 13 hình, tạo báo cáo PDF/Word và slide từ chính các file CSV | `src/final/figures.py` (`all_figures`), `tools/build_final_pdf.py`, `tools/build_final_docx.py`, `tools/build_final_slides.py` | `RUN/figures/*.png`, `output/` |

Lệnh chạy lại toàn bộ bước 2–5 (khoảng 7 phút): `python -X utf8 src/final/run_final.py`. Lệnh này tạo thư mục `experiments/final_<thời gian>/` mới. Bốn lần chạy cho các bảng kết quả giống nhau từng byte.

## B. Bảng dữ liệu nguồn (toàn bộ là dữ liệu thật, tải công khai)

| Nguồn | Link | Số bản ghi | File trên máy |
|---|---|---|---|
| NVD JSON 2.0 feeds | https://nvd.nist.gov/vuln/data-feeds | 2023: 31.520; 2024: 39.384; 2025: 45.311; 2026: 63.170 CVE | `data/nvd/raw/`, `data/extra/nvd/` |
| NVD CVE Change History API | https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`) | 1.186.999 sự kiện (241 file, 01/2025–11/2026) | `data/extra/nvd_history/` |
| EPSS (FIRST) | https://www.first.org/epss/data ; https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz | 23 snapshot đầu tháng (7.201.274 dòng) + ngày 17/06/2026 (341.232 dòng) | `data/epss/`, `data/extra/epss/` |
| CISA KEV | https://github.com/cisagov/kev-data | 1.814 CVE (dateAdded mới nhất 04/12/2026) | `data/extra/kev-data/` |
| Exploit-DB | https://gitlab.com/exploit-database/exploitdb | 47.182 exploit, 27.932 CVE | `data/extra/exploitdb/` |
| Metasploit | https://github.com/rapid7/metasploit-framework | 7.285 module, 3.228 CVE | `data/extra/metasploit/` |

Kiểm tra số đếm: `RUN/dataset/data_audit.json` (khóa `snapshot.feeds`, `history_windows`, `kev_entries`, `exploitdb_cves`, `metasploit_cves`). Checksum SHA-256 của 273 file đầu vào nằm ở `RUN/run_manifest.json`.

## C. Từng bảng, từng hình

Mỗi mục ghi: **Thể hiện gì / Nguồn gốc / Code tính / File kết quả / Lệnh tạo lại / Câu trả lời mẫu.** Trong ngoặc là số thứ tự tương ứng trên slide (slide đánh số riêng).

Lệnh tạo lại chung:

- Bảng/hình kết quả: `python -X utf8 src/final/run_final.py`
- Báo cáo PDF/Word: `python -X utf8 tools/build_final_pdf.py` và `python -X utf8 tools/build_final_docx.py`
- Slide: `python -X utf8 tools/build_final_slides.py`

### Bảng 1 – Các công trình liên quan (slide: Bảng 1, 2 trang)
- **Thể hiện:** 10 bài báo đã bình duyệt: dữ liệu, phương pháp, kết quả và hạn chế của từng bài.
- **Nguồn:** chính các bài báo. DOI kiểm tra trên Crossref (api.crossref.org) ngày 05/12/2026; cột "Kết quả chính" lấy từ abstract chính thức qua OpenAlex ngày 06/12/2026. DOI đầy đủ ở mục 7.3 của báo cáo, ví dụ [1] https://doi.org/10.1093/cybsec/tyae032, [2] https://doi.org/10.1145/3436242.
- **Code / file:** không do chương trình tính. Bảng viết tay trong `docs/FINAL_REPORT_DRAFT.md`.
- **Nếu thầy hỏi** bảng lấy ở đâu **thì trả lời:** "Em tra 10 bài có DOI trên Crossref, đọc abstract chính thức trên OpenAlex rồi tóm tắt. Em không dùng bài chỉ có trên arXiv."

### Bảng 3 – Nguồn dữ liệu và số bản ghi (slide: Bảng 2)
- **Thể hiện:** 6 nguồn dữ liệu, link và số bản ghi (giống mục B ở trên).
- **Code:** tải bằng `tools/download_extra.py`. Đếm bằng `count_nvd`, `count_history`, `count_epss`, `count_csv`, `count_msf`. Khi dựng panel, `pit_build.build_panel` đếm lại và ghi vào audit.
- **File:** `data/extra/extra_manifest.csv` và `RUN/dataset/data_audit.json`.
- **Nếu thầy hỏi** số bản ghi có thật không **thì trả lời:** "Dạ thật ạ. Script đếm trực tiếp từ file tải về và ghi cả checksum. Thầy có thể mở data_audit.json hoặc chạy kiem_tra_so_lieu.py để xem."

### Bảng 4 – Số lượng theo mốc cắt (không đưa lên slide)
- **Thể hiện:** mỗi mốc T có bao nhiêu ứng viên, bao nhiêu bị loại (rejected, thiếu EPSS), bao nhiêu nhãn dương 90/180 ngày, bao nhiêu CVE có CVSS khác snapshot.
- **Nguồn:** NVD history + EPSS + KEV (bước 3).
- **Code:** `pit_build.build_panel`. Biến đếm `c[...]` cộng dồn trong vòng lặp từng mốc.
- **File:** `RUN/dataset/cutoff_counts.csv`.
- **Nếu thầy hỏi thì trả lời:** "Mỗi dòng là một mốc cắt. Script đếm khi dựng bộ dữ liệu và lưu ra cutoff_counts.csv."

### Bảng 5 – Chia tập train / validation / test (slide: Bảng 3)
- **Thể hiện:** train 2025-02…10 (177.289 dòng, 86 dương), validation 2026-01…03 (157.240 / 75), test 2026-06…09 (358.813 / 92 lượt dương, 54 CVE).
- **Code:** `evaluate_final.split_cutoffs` lấy mốc theo `config_final.json` (khóa `splits`). Bảng do `evaluate_final.run` bước đầu tạo ra.
- **File:** `RUN/results/split_summary.csv`.
- **Nếu thầy hỏi** vì sao có tháng bị bỏ **thì trả lời:** "Đó là embargo 2 tháng. Nhãn nhìn trước 90 ngày, nên nếu không bỏ thì nhãn của tập train sẽ chồng lên thời gian của tập sau. Unit test `test_split_embargo` kiểm tra điều này."

### Bảng 6 – Kết quả trên tập test (slide: Bảng 4)
- **Thể hiện:** Recall/Precision ở ngân sách 1/5/10%, AP, nDCG và workload của 8 chính sách + 2 tham chiếu rò rỉ. Kèm KTC 95%.
- **Code:** `evaluate_final.run` bước 3 (điểm số, `metrics_final.evaluate_scores`) và bước 4 (KTC bằng `metrics_final.PairedBootstrap`, `ci`).
- **File:** `RUN/results/test_metrics.csv` (ví dụ GBM 0,508 [0,406; 0,607], CVSS 0,408, EPSS 0,323). Theo từng mốc: `test_metrics_per_cutoff.csv`.
- **Nếu thầy hỏi** 0,508 nghĩa là gì **thì trả lời:** "Nếu chỉ vá 5% số CVE đứng đầu danh sách mỗi tháng, mô hình bắt được khoảng 51% số CVE sẽ vào KEV trong 90 ngày tới. Con số này là trung bình 4 mốc test."

### Bảng 7 – McNemar + Holm (slide: Bảng 5)
- **Thể hiện:** với 92 cặp (mốc, CVE dương), đếm số CVE chỉ GBM bắt được và số CVE chỉ đối thủ bắt được, rồi tính p và p đã hiệu chỉnh Holm.
- **Code:** bước 5 của `evaluate_final.run`, dùng `metrics_final.hits_at_budget`, `mcnemar_exact`, `holm`.
- **File:** `RUN/results/mcnemar_holm.csv`. Ví dụ GBM vs EPSS 22/6, p = 0,0037, Holm = 0,033; GBM vs CVSS 18/7, Holm = 0,173.
- **Nếu thầy hỏi thì trả lời:** "McNemar so hai mô hình trên cùng các CVE. Holm điều chỉnh vì em so 9 lần. Sau điều chỉnh, GBM hơn EPSS có ý nghĩa nhưng chưa hơn CVSS có ý nghĩa."

### Bảng 8 – Hòa điểm (không đưa lên slide; số có trên slide "kiểm định thống kê")
- **Thể hiện:** cận dưới và cận trên của Recall@5% khi đặt CVE dương ở cuối hoặc ở đầu khối điểm bằng nhau. CVSS: 0,204 – 0,434. Luật tầng: 0,199 – 0,867.
- **Code:** `metrics_final.tie_bounds`, `bounded_ranks` (bước 3).
- **File:** `RUN/results/tie_bounds.csv`.
- **Nếu thầy hỏi thì trả lời:** "CVSS chỉ có khoảng 100 giá trị, nên hàng nghìn CVE bằng điểm nhau. Kết quả phụ thuộc cách phá hòa, nên em báo cả cận dưới và cận trên."

### Bảng 9 – Điểm vận hành τ* (số có trên slide "ma trận nhầm lẫn")
- **Thể hiện:** ngưỡng chọn trên validation; trên test đánh dấu bao nhiêu CVE và TP/FP/FN/TN. GBM: 11,8% được đánh dấu, TP 61, FN 31, FP 42.281, TN 316.440.
- **Code:** `evaluate_final.tau_star` (chọn trên validation), bước 3 tính trên test, `metrics_final.confusion`.
- **File:** `RUN/results/operating_point_tau.csv`. Ngưỡng nằm ở `frozen_params.json` (khóa `tau_star`).

### Bảng 10 – Bốn tập dữ liệu D1–D4 (slide: Bảng 6)
- **Thể hiện:**
  - D1: tập test chính, nhãn 90 ngày.
  - D2: mốc 2026-04…06, nhãn 180 ngày.
  - D3: bộ giữa kỳ, mốc 17/06/2026, 24 dương. GBM bắt 16/24.
  - D4: CVE cũ 2023–2024, 11 dương.
- **Code:** bước 11 của `evaluate_final.run` (hàm con `bench_eval`).
- **File:** `RUN/results/benchmark_datasets.csv`. Đối chiếu bộ giữa kỳ: `RUN/results/midterm_benchmark_match.json` và `experiments/final_run/candidates.csv`.
- **Nếu thầy hỏi thì trả lời:** "Thầy yêu cầu ít nhất 3 tập dữ liệu nên em chạy 4 tập, cùng mô hình đã đóng băng."

### Bảng D1–D5 trên slide 14 trang (slide 4: Bảng 1; slide 3: Hình 1; slide 11: Bảng 3)
- **Thể hiện:** mô hình đã khóa tham số chạy trên 5 tập: D1 (chính), D2 (nhãn 180 ngày), D3 (giữa kỳ), D4 (CVE cũ 2023–2024), D5 (nhãn Exploit-DB).
- **Link dữ liệu:** NVD https://nvd.nist.gov/vuln/data-feeds ; NVD History https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`) ; EPSS https://www.first.org/epss/data ; KEV https://github.com/cisagov/kev-data ; Exploit-DB https://gitlab.com/exploit-database/exploitdb ; Metasploit https://github.com/rapid7/metasploit-framework.
- **Số liệu:** D1 358.813 dòng/92 dương; D2 207.899/64; D3 68.032/24; D4 243.770/11; D5 201.326/52. Recall@5% của GBM: 0,508 / 0,342 / 0,667 / 0,333 / 0,317.
- **Code:** `src/final/cross_dataset.py`. **File:** `experiments/cross_dataset_20261207T072426Z/`. **Lệnh:** `python -X utf8 src/final/cross_dataset.py`.
- **Nếu thầy hỏi** "mô hình có chỉ tốt trên dữ liệu của em không" **thì trả lời:** "Em khóa mô hình rồi chạy thêm 4 tập khác. Mô hình học (GBM hoặc LR) tốt nhất ở D1, D3, D5; GBM có AP cao nhất ở D2, D3, D5. Với CVE cũ (D4) thì EPSS tốt hơn, em ghi rõ là hạn chế."

### Bảng 11 – Ablation (Hình 10 trên slide)
- **Thể hiện:** bỏ lần lượt từng nhóm đặc trưng (CVSS, EPSS, exploit, meta) rồi đo lại Recall@5%, chạy 3 seed. GBM đủ đặc trưng 0,518; bỏ meta 0,371; bỏ CVSS 0,402; bỏ EPSS 0,460; bỏ exploit 0,517.
- **Code:** bước 8 của `evaluate_final.run`.
- **File:** `RUN/results/ablation.csv`.

### Bảng hiệu chuẩn (không đánh số; số có trên slide)
- **Thể hiện:** ECE và Brier. ECE: LR 0,00017; GBM 0,00045; EPSS thô 0,00604.
- **Code:** bước 9, `metrics_final.calibration`.
- **File:** `RUN/results/calibration.csv`, `reliability_bins.csv`.

### Bảng 12 – So sánh bài báo gốc với DT137 (slide 24: Bảng 7; slide 25)
- **Thể hiện:**
  - bài báo [1] so với DT137 theo từng tiêu chí;
  - cách chấm CVSS×EPSS của bài báo (Recall@5% 0,362) so với PITRank-GBM (0,508);
  - bộ ghép CPE → CVE offline;
  - mức báo động thừa của luật CVSS ≥ 7 / ≥ 9.
- **Nguồn:**
  - kết quả của lần chạy chính thức;
  - feed NVD 2023–2026 (phần `configurations/cpeMatch`);
  - CPE trong Phụ lục 2 của bài báo tyae032;
  - các con số do bài báo tự nêu (1.232 domain có CPE không phiên bản, 2.118 domain chỉ có CVE "Unknown", độ phủ 32%) – trang 13 và mục Limitations.
- **Code:**
  - `src/final/paper_compare.py`, hàm `main` (phần 1: công thức của bài báo; 2: bộ ghép CPE; 3: tập báo động; 4: bảng so sánh), và hàm `boundary_check`;
  - bộ ghép nằm ở `src/final/cpe_match.py` (`parse_cpe`, `in_range`, `CpeIndex.match`), có 7 unit test trong `tests/test_cpe_match.py`.
- **File:** `experiments/paper_comparison_20261207T034012Z/`, gồm:
  - `comparison_table.csv`;
  - `paper_formula_vs_gbm.csv` và `paper_formula_bootstrap_diff.csv` (chênh lệch +0,144 [0,032; 0,251]);
  - `cpe_validation.json` (179.385 CVE, 698.538 điều kiện, 674.924/674.935 kiểm tra đạt, khoảng 153 truy vấn/giây);
  - `appendix_cpe_matches.csv`;
  - `alarm_set.csv`.
  Số McNemar 19/7, p = 0,029, Holm = 0,145 lấy từ `RUN/results/mcnemar_holm.csv`.
- **Lệnh tạo lại:** `python -X utf8 src/final/paper_compare.py` (khoảng 5 phút, tạo thư mục `experiments/paper_comparison_<thời gian>/` mới).
- **Nếu thầy hỏi** "bài em hơn bài báo chỗ nào" **thì trả lời:** "Bài báo chấm điểm nhưng không kiểm chứng. Em kiểm chứng bằng nhãn KEV thật: ở 5%, cách chấm của bài báo bắt 36,2%, mô hình của em bắt 50,8%. Ngoài ra em làm theo thời gian, có thống kê, tái lập được, và hiện thực bộ ghép CPE → CVE mà tác giả đề xuất. Bài báo hơn em ở chỗ đo thiết bị thật của 3.095 county."

### Các hình (code vẽ: `src/final/figures.py`, hàm `all_figures`; file ảnh ở `RUN/figures/`)

| Hình (báo cáo / slide) | File ảnh | Vẽ từ dữ liệu nào | Ý chính |
|---|---|---|---|
| – / 1 – Số CVE mỗi năm và số CVE vào KEV (slide 2) | `output/slide_figs/fig_cve_kev_per_year.png` | Số CVE trong 4 feed NVD JSON 2.0 (31.520 / 39.384 / 45.311 / 63.170; feed 2026 tính đến 24/09/2026) và trường `dateAdded` của `data/extra/kev-data/known_exploited_vulnerabilities.json` (bản 2026.12.04: 187 / 186 / 245 / 330 CVE thêm vào KEV năm 2023–2026). Vẽ bằng hàm `intro_chart` trong `tools/build_final_slides.py` | Mỗi năm hàng chục nghìn CVE nhưng chỉ vài trăm CVE vào KEV → phải xếp hạng ưu tiên |
| 1 / 2 – Kiến trúc PITRank | `fig_architecture.png` | **Do mình tự vẽ** bằng code (hàm `figures.architecture`), không lấy từ bài khác | Luồng: dữ liệu point-in-time → 4 nhóm đặc trưng → GBM → xếp hạng |
| 2 / 3 – Ứng viên và nhãn dương theo mốc | `fig_dataset_cutoffs.png` | `dataset/cutoff_counts.csv` | Số ứng viên tăng từ 4 nghìn lên 106 nghìn; nhãn dương chỉ 5–27 mỗi mốc |
| 3 / 4 – Tỉ lệ CVSS khác snapshot | `fig_cvss_leakage.png` | `cutoff_counts.csv`, cột `cvss_differs_snapshot` / `rows` | Mốc càng cũ, CVSS càng bị sửa nhiều sau đó → rò rỉ |
| 4 / – Phân bố CVSS, EPSS, tuổi CVE | `fig_eda_distributions.png` | `dataset/panel.csv.gz` | So sánh nhãn dương và nhãn âm |
| 5 / – Recall@5% và AP trên test | `fig_test_results.png` | `results/test_metrics.csv` | Bảng 6 dưới dạng biểu đồ |
| 6 / 5 – Ma trận nhầm lẫn | `fig_confusion_tau.png` | `results/operating_point_tau.csv` | TP 61, FN 31, FP 42.281, TN 316.440 |
| 7 / 8 – Ổn định theo mốc | `fig_stability_cutoffs.png` | `results/stability_cutoffs.csv` | Kết quả dao động theo tháng |
| 8 / 9 – Boxplot 10 seed | `fig_seed_boxplot.png` | `results/seed_stability.csv` | GBM 0,501 ± 0,016; LR 0,482 ± 0,009 |
| 9 / 6 – Đồ thị tin cậy | `fig_reliability.png` | `results/reliability_bins.csv` | Xác suất dự đoán so với tỉ lệ thật |
| 10 / 7 – Decision curve | `fig_decision_curve.png` | `results/decision_curve.csv` | Lợi ích ròng theo ngưỡng |
| 11 / 11 – SHAP | `fig_shap_summary.png` | `results/shap_values.npy`, `shap_X.npy` (bước 12) | Đặc trưng quan trọng nhất: epss, age_days, cvss, epss_pct |
| 12 / – Rủi ro theo vendor (thay Fig. 21) | `fig_vendor_risk.png` | `results/vendor_risk.csv` (tạo bởi `src/final/vendor_risk.py`, hàm `run`) | mean 0,092, median 0,024 |
| – / 10 – Ablation | `fig_ablation.png` | `results/ablation.csv` | Bỏ meta hoặc CVSS làm kết quả giảm nhiều nhất |

**Nếu thầy hỏi** sơ đồ kiến trúc lấy ở đâu **thì trả lời:** "Sơ đồ do em tự vẽ bằng code trong figures.py, mô tả đúng các bước của chương trình."

### Các con số lẻ hay bị hỏi

| Con số | Ý nghĩa | Lấy ở đâu |
|---|---|---|
| 99,57% | Phát lại lịch sử NVD trùng điểm CVSS của snapshot ở 108.019/108.481 CVE | `dataset/data_audit.json`, khóa `replay_vs_snapshot_validation` |
| 17,6% (47/267) | Tỉ lệ CVE dương có CVSS tại mốc khác snapshot | Đếm từ `dataset/panel.csv.gz` (cột `cvss_differs_snapshot`, nhãn dương, panel `pit`). `kiem_tra_so_lieu.py` đếm lại |
| 11.331 | Số bản ghi NVD bị sửa sau cutoff trong bài giữa kỳ | `experiments/final_run/config.used.json` (`cvss_modified_after_cutoff_count`) |
| 0,881 | Recall@5% của GBM trên chính tập train (quá khớp) | `results/stability_cutoffs.csv`, các dòng `split = train`, `policy = GBM` |
| 0,097 / 0,414 | Recall@5% của CVSS khi chỉ lấy vector NVD chấm / chỉ lấy v3.x | `results/cvss_source_sensitivity.csv` (bước 12b) |
| 0,586 / 0,0817 | Mean/median rủi ro county trong Fig. 21 bài báo nền | Bài tyae032, ghi lại ở `config_final.json` (khóa `paper_fig21`) |
| 47–58% và 8–16% | Kết quả EPSS và CVSS của Wang & Xu | Abstract bài Wang & Xu, IEEE Access 2026 (tài liệu [9]) |
| w = 0; C = 0,01; lr = 0,05, depth = 3 | Tham số chọn trên validation | `results/frozen_params.json`; lưới thử ở `tuning_validation.csv` |

## D. Câu hỏi khó và câu trả lời mẫu

1. **Sao biết là dữ liệu thật?** — "Mọi file tải từ trang chính thức. Link, ngày tải và checksum SHA-256 ghi trong extra_manifest.csv và run_manifest.json. Số bản ghi đếm trực tiếp từ file, không có dữ liệu sinh ngẫu nhiên."
2. **Vì sao chia theo thời gian, không chia ngẫu nhiên?** — "Thực tế mình dự đoán tương lai. Nếu chia ngẫu nhiên thì train sẽ 'nhìn thấy' thông tin của tương lai và kết quả bị đẹp giả. Em còn để trống 2 tháng giữa các tập vì nhãn nhìn trước 90 ngày."
3. **Rò rỉ ở bài giữa kỳ là gì?** — "Giữa kỳ em lấy CVSS từ bản NVD tải tháng 9 để đánh giá mốc tháng 6. Có 11.331 bản ghi đã bị sửa sau mốc đó. Cuối kỳ em dựng lại CVSS đúng tại từng mốc bằng lịch sử thay đổi của NVD. Kết quả CVSS giảm từ 0,464 xuống 0,408, chứng tỏ cách cũ lạc quan."
4. **Vì sao khóa ngưỡng τ* trên validation?** — "Nếu chọn ngưỡng trên test thì như xem đáp án trước khi thi. Em chọn trên validation, ghi vào frozen_params.json rồi mới chạy test một lần."
5. **GBM cao nhất sao lại nói chưa chắc hơn CVSS?** — "Trên 92 cặp, GBM bắt 18 CVE mà CVSS bỏ sót, CVSS bắt 7 CVE mà GBM bỏ sót. p = 0,043, nhưng em so 9 lần nên phải hiệu chỉnh Holm, còn 0,173 > 0,05. Với ít nhãn như vậy em không dám kết luận chắc chắn."
6. **Bootstrap là gì?** — "Lấy mẫu lại có hoàn lại 2.000 lần rồi tính lại kết quả, để biết con số dao động trong khoảng nào. Đó là khoảng tin cậy 95%."
7. **McNemar và Holm là gì?** — "McNemar so hai mô hình trên cùng tập CVE, chỉ nhìn những CVE mà hai bên khác nhau. Holm điều chỉnh p khi so nhiều lần, để tránh 'may mắn' ra có ý nghĩa."
8. **ECE là gì?** — "Đo xem xác suất mô hình nói có khớp tỉ lệ thật không. ECE càng nhỏ càng khớp. EPSS thô lệch nhiều nhất vì EPSS dự đoán khai thác trong 30 ngày, không phải vào KEV trong 90 ngày."
9. **SHAP là gì?** — "SHAP cho biết mỗi đặc trưng đẩy xác suất lên hay xuống bao nhiêu. Theo SHAP, EPSS, tuổi CVE và CVSS quan trọng nhất."
10. **Hạn chế?** — "Ít nhãn dương (92 lượt test, 54 CVE). Chỉ có CVE từ 2025. KEV không phải toàn bộ lỗ hổng bị khai thác. Ngưỡng τ* không giữ đúng 5% khi phân phối thay đổi. SSVC chỉ có từ 17/06/2026 nên chưa dùng được."
11. **Sao không giống kết quả Wang & Xu?** — "Họ chỉ dùng CVSS do NVD chấm. Khi em chỉ giữ vector NVD chấm, CVSS cũng tụt còn 0,097, giống họ. Khi dùng cả điểm của CNA, CVSS mạnh lên 0,408. Vậy khác biệt nằm ở nguồn điểm CVSS."
12. **Bài em hơn bài báo ở chỗ nào?** — "Bài báo chấm rủi ro bằng CVSS×EPSS nhưng không kiểm chứng, chỉ một thời điểm, không có thống kê. Em kiểm chứng bằng KEV trên 20 mốc: 36,2% so với 50,8% ở ngân sách 5%. Chênh lệch có KTC 95% [0,032; 0,251], nhưng sau Holm p = 0,145 nên em chưa khẳng định chắc chắn. Em cũng làm bộ ghép CPE → CVE offline mà tác giả đề xuất. Bài báo hơn em ở chỗ đo thiết bị thật của 3.095 county."
