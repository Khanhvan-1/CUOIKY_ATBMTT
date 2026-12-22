# DT137 - Ưu tiên CVE bằng CVSS, EPSS và CISA KEV

Bài thực nghiệm hồi cứu so sánh ranking CVE trên snapshot NVD 2025-2026, EPSS ngày 17/06/2026 và KEV được ghi nhận đến 24/09/2026. Bản hoàn thiện dùng một luồng chính, lưu mọi cấu hình và kết quả từng seed.

**Giới hạn cần đọc:** CVSS lấy từ snapshot NVD sau cutoff. Bản chạy tái lập được không đồng nghĩa đã chứng minh hết rò rỉ thời gian. Xem `docs/PROTOCOL.md` và phần giới hạn trong báo cáo.

## Cài đặt

- Python 3.12 (đã kiểm chứng với CPython 3.12.14).
- Chạy `git lfs install` **trước khi clone**, vì hai file NVD `data/nvd/raw/nvdcve-2.0-2025.json` và `nvdcve-2.0-2026.json` lưu bằng Git LFS.
- Sau khi clone: `python -m pip install -r requirements-final.txt`.

```powershell
git lfs install
git clone https://github.com/Khanhvan-1/CUOIKY_ATBMTT.git
cd CUOIKY_ATBMTT
python -m pip install -r requirements-final.txt
```

## Cách chạy (mọi thứ chạy bằng lệnh, không có file .cmd/.ps1)

Mở PowerShell tại thư mục `D:\ATHTTT\GK\DT137`:

```powershell
python -m pip install -r requirements-final.txt          # một lần, cho phần cuối kỳ
python -X utf8 -m unittest discover -s tests -v          # 45 test (18 giữa kỳ + 20 cuối kỳ + 7 bộ ghép CPE)
python -X utf8 src/final/run_final.py                    # thực nghiệm cuối kỳ, ~7 phút → experiments/final_<UTC>/
python -X utf8 src/run_pipeline.py                       # chỉ chạy pipeline giữa kỳ
python -B -X utf8 tools/ket_qua.py                       # đối chiếu số liệu bài báo gốc với kết quả DT137
python -X utf8 tools/show_ket_qua.py                    # in nhanh (<1 giây) mọi số trên slide 7 phút, kèm file nguồn
python -X utf8 tools/export_vector_figures.py          # vẽ lại 15 hình dạng vector SVG + PDF vào output/figures_vector (không chạy lại thực nghiệm)
python -X utf8 tools/build_final_pdf.py                  # xuất lại output/Bao_cao_cuoi_ky_DT137.pdf
python -X utf8 tools/build_final_docx.py                 # xuất lại output/Bao_cao_cuoi_ky_DT137.docx (cần Microsoft Word)
python -X utf8 tools/build_final_slides.py               # tạo lại bộ 14 slide gốc (GHI ĐÈ output/Slide_cuoi_ky_DT137.pptx, mất các chỗ sửa tay; không cần chạy)
python -X utf8 src/final/paper_compare.py               # so sánh với bài báo gốc + bộ ghép CPE→CVE (~5 phút) → experiments/paper_comparison_<UTC>/
python -X utf8 src/final/cross_dataset.py               # chạy mô hình đã khóa trên 5 tập D1–D5 (~vài phút) → experiments/cross_dataset_<UTC>/
python -X utf8 tools/kiem_tra_so_lieu.py                # in mọi con số chính kèm file nguồn (chuẩn bị vấn đáp)
python -X utf8 tools/build_nguon_goc_docx.py             # xuất lại output/Nguon_goc_so_lieu.docx từ docs/NGUON_GOC_SO_LIEU.md
python -X utf8 tools/build_nguon_goc_docx.py --kich-ban  # xuất lại output/Kich_ban_thuyet_trinh.docx từ docs/KICH_BAN_THUYET_TRINH.md
python -X utf8 tools/build_nguon_goc_docx.py --nguon-du-lieu  # xuất lại output/Nguon_du_lieu_va_link.docx (nguồn dữ liệu + link tải) từ docs/NGUON_DU_LIEU.md
```

## Mở bài và kết quả

- `research_paper_summary.md`: phiếu tái lập và ánh xạ với bài báo.
- `experiments/final_run/`: kết quả đã chạy lại từ dữ liệu gốc.

## Chạy từ đầu

Mở terminal tại **thư mục DT137**, dùng Python 3.12. Môi trường kiểm chứng là CPython 3.12.14. Pipeline, kiểm thử và demo chỉ dùng thư viện chuẩn; không cần pip, Internet, API key, GPU hoặc pandas. `requirements.txt` để trống dependency có chủ đích; `environment.lock.json` ghi môi trường.

```powershell
python --version
python -X utf8 -m unittest discover -s tests -v
python -X utf8 src/run_pipeline.py
```

Mỗi lần chạy in một thư mục mới `experiments/run_<UTC>/`. Thư mục output không được chứa kết quả cũ. Bốn nguồn gốc cần đúng checksum trong `data_manifest.csv`. Các file dữ liệu có sẵn trong gói cục bộ, nên việc chạy từ đầu không cần tải lại dữ liệu đang thay đổi trên mạng.

Để dùng cấu hình khác hoặc chọn nơi lưu:

```powershell
python -X utf8 src/run_pipeline.py --config config.json --output experiments/my_new_run
```

Thay cutoff cũng phải thay snapshot EPSS đúng ngày. Tên cột EPSS giữ `17_06` để tương thích dữ liệu ban đầu; ngày nguồn thật được xác thực qua header. Dữ liệu trong `candidate_dataset` là thông tin tham chiếu của run gốc, không được dùng để cưỡng ép số hàng của một run mới.

## Cấu trúc tối giản

```text
src/
  core.py           xác thực, score, ranking, metric, khoảng tin cậy
  prepare_data.py   đọc raw, join, loại lỗi, tạo candidate và EDA
  evaluate.py       ma trận chính sách/cohort/seed, kiểm định, phân tích lỗi
  run_pipeline.py   manifest, test, điều phối, timing, metadata
tests/
  test_core.py      18 unit/integration/negative tests
  fixtures/        bảng tổng hợp cũ dùng để đối chiếu hồi quy
data/               chỉ giữ bốn nguồn gốc đang sử dụng
experiments/final_run/   kết quả được dùng trong báo cáo
docs/               giao thức, threat model, nguồn dữ liệu, kịch bản demo
output/             báo cáo và slide
tools/              mã xuất tài liệu, không thuộc pipeline khoa học
archive/            bản nén dự phòng các file đã dọn
```

## Đọc các artifact

| File trong run | Nội dung |
|---|---|
| `candidates.csv` | Ứng viên sau join; ngày, điểm, nhãn và cờ leakage |
| `excluded.csv` | CVE bị loại và lý do đầu tiên |
| `data_audit.json` | EDA, phiên bản CVSS, metadata nguồn, số lượng và thiếu dữ liệu |
| `metrics.csv` | Recall, nDCG từng chính sách/seed/K |
| `workloads.csv` | Số CVE để đạt 50% recall |
| `summary.csv` | Trung bình, min/max và SD qua seed |
| `top_rankings.csv` | Các vị trí đầu, score và đặc trưng |
| `positive_ranks.csv` | Rank của mọi future KEV cho phân tích lỗi/migration |
| `cohort_status.csv` | Cohort đánh giá được hoặc không còn positive |
| `recall_intervals.csv` | Khoảng Wilson theo seed, không gộp seed như mẫu độc lập |
| `paired_tests.csv` | McNemar chính xác, p và p hiệu chỉnh Holm |
| `ranking_timing.csv` | Thời gian mỗi lượt xếp hạng |
| `legacy_comparison.csv` | So với 12 dòng tổng hợp ban đầu |
| `run_metadata.json` | Trạng thái, OS, CPU, Python, thời gian, peak memory, hash mã |
| `tests.log` | Log kiểm thử |
| `config.used.json` | Cấu hình thực dùng |
| `input_manifest.csv` | Checksum nguồn |
| `artifact_manifest.csv` | Checksum artifact trong run, trừ chính file manifest này |

## Đánh giá đúng phạm vi

Các seed chỉ thay đổi phá hòa, không phải ba tập dữ liệu độc lập. `future_kev=0` không có nghĩa không bị khai thác. `lastModified` là ngày sửa bản ghi NVD, không riêng CVSS. Cohort lọc bản ghi cập nhật sau cutoff mất cả 24 positive nên phải báo không đánh giá được.

Phép cộng dùng EPSS percentile. Biến thể `CVSS_X_EPSS` dùng EPSS probability. `CVSS_EPSS_625_375` giữ tỉ lệ 5:3 để ablation phần thưởng KEV. Xem `docs/PROTOCOL.md` để hiểu cách áp dụng kiểm định và các giả định.

## Xuất lại tài liệu

Không cần xuất lại để chạy thực nghiệm. PDF và PowerPoint đã được xuất sẵn. Trình tạo PDF cần `reportlab` và `pypdf`, cùng font Arial trên Windows; các phiên bản tạo tài liệu được ghi trong `tools/requirements-report.txt`. Chạy `python -X utf8 tools/build_report.py` sau khi có `experiments/final_run`.

Trình tạo PowerPoint `tools/build_slides.mjs` dùng bộ `@oai/artifact-tool` của Codex và bộ kiểm tra đi kèm. Đường dẫn runtime trong script thuộc máy đã tạo bài; muốn xuất lại trên máy khác cần điều chỉnh chúng. Đây không phải dependency của pipeline khoa học.

Thư mục liên kết `tools/node_modules` phục vụ xuất slide đã được dọn. Khi cần xuất lại, phải cung cấp `@oai/artifact-tool` từ runtime Codex cho trình tạo slide. Biên bản kiểm tra bộ bài cuối nằm trong `docs/VALIDATION.md`.

Sửa file Markdown báo cáo không tự đổi PDF; nội dung PDF được sinh từ `tools/build_report.py` và CSV. Khi sửa số liệu, phải chạy lại thực nghiệm rồi tạo lại báo cáo, không sửa tay bảng kết quả trong PDF.

## Những việc người nộp cần xác nhận

Bổ sung tên, MSSV, lớp, giảng viên nếu mẫu môn học yêu cầu. Kiểm tra slide hay video theo quy định giảng viên; có slide và kịch bản, chưa có video ghi hình. Ngày tải gốc, commit snapshot KEV và điều khoản phân phối lại NVD/EPSS chưa được xác minh đầy đủ; các chỗ này được ghi rõ thay vì bịa thông tin. Không cần quét hoặc tấn công hệ thống thật để hoàn thành demo.

## Dọn file và phục hồi

24 script thử nghiệm/kiểm tra cũ, các bảng trung gian, hình cũ và hai snapshot EPSS ngoài luồng chính nằm trong `archive/legacy_before_cleanup.zip`. Bản nén giữ đường dẫn tương đối và manifest gốc. `archive/cleanup_manifest.json` liệt kê file đã dọn. Muốn xem lại, giải nén vào thư mục riêng; không ghi đè pipeline mới.

---

# Phần cuối kỳ (bổ sung 05/12/2026): DT137-PIT-2025-2026 và PITRank

Phần giữa kỳ ở trên giữ nguyên: `src/*.py`, `tests/test_core.py`, `experiments/final_run/`. README gốc được sao lưu ở `archive/midterm_snapshot/README.md`. Mã cuối kỳ nằm riêng trong `src/final/`.

- Yêu cầu của thầy (chép lời từ video): `../yeu_cau_video/yeu_cau_tong_hop.md`
- Báo cáo nháp: `docs/FINAL_REPORT_DRAFT.md`
- Bản chạy chính: `experiments/final_20261206T061148Z/`. Ba lần chạy trước đó (05/12/2026) cho bảng kết quả trùng từng byte; đã xoá để gọn thư mục, có thể tái lập bằng lệnh `python -X utf8 src/final/run_final.py`.

## Chạy

```powershell
python -m pip install -r requirements-final.txt
python -X utf8 -m unittest discover -s tests -v        # 45 test, gồm test chống rò rỉ tương lai
python -X utf8 src/final/run_final.py                   # khoảng 7 phút, tạo experiments/final_<UTC>/
```

`--quick` chạy nhanh với 3 seed và 200 bootstrap. `--panel <path>` dùng lại panel đã dựng.

## Nguồn dữ liệu (đều là dữ liệu thật)

| Nguồn | Link | Số bản ghi |
|---|---|---|
| NVD JSON 2.0 feeds 2023–2026 | https://nvd.nist.gov/vuln/data-feeds | 31.520 / 39.384 / 45.311 / 63.170 CVE |
| NVD CVE Change History API | https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`) | 1.186.999 sự kiện, 01/2025–11/2026 (241 file) |
| EPSS | https://www.first.org/epss/data ; https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz | 23 snapshot đầu tháng (7.201.274 dòng) + 2026-06-17 (341.232) |
| CISA KEV | https://github.com/cisagov/kev-data (trang gốc cisa.gov/known-exploited-vulnerabilities-catalog có thể chặn truy cập từ Việt Nam; mở link GitHub thay thế) | 1.814 CVE (tới 2026-12-04) |
| Exploit-DB | https://gitlab.com/exploit-database/exploitdb | 47.182 exploit / 27.932 CVE |
| Metasploit | https://github.com/rapid7/metasploit-framework (db/modules_metadata_base.json) | 7.285 module / 3.228 CVE |

### Năm tập dữ liệu dùng để đánh giá (D1 là baseline, D2–D5 để kiểm tra mô hình có tốt trên dữ liệu khác không)

| Tập | Lấy từ | Thời gian / mốc | Dòng | CVE | Dương (CVE) | Nhãn |
|---|---|---|---|---|---|---|
| D1 – DT137-PIT (chính) | NVD feeds + NVD History + EPSS + KEV (link ở bảng trên) | 2026-06-01…09-01 (4 mốc) | 358.813 | 105.822 | 92 (54) | vào KEV ≤ 90 ngày |
| D2 – nhãn 180 ngày | như D1 | 2026-04-01…06-01 (3 mốc) | 207.899 | 75.880 | 64 (41) | vào KEV ≤ 180 ngày |
| D3 – bộ giữa kỳ | NVD + EPSS 17/06/2026 + KEV | 17/06/2026 | 68.032 | 68.032 | 24 | vào KEV sau 17/06/2026 |
| D4 – CVE cũ 2023–2024 | NVD feeds 2023, 2024 + EPSS + KEV | 4 mốc test | 243.770 | 60.944 | 11 (7) | vào KEV ≤ 90 ngày |
| D5 – nhãn Exploit-DB | NVD + EPSS + https://gitlab.com/exploit-database/exploitdb | 2026-06-01…08-01 (3 mốc) | 201.326 | 76.059 | 52 (39) | exploit công khai đầu tiên ≤ 90 ngày |

Kết quả: `experiments/cross_dataset_20261207T072426Z/` (`cross_dataset_metrics.csv`, `cross_dataset_mcnemar.csv`, `cross_dataset_datasets.csv`, `fig_cross_dataset.png`).

Số lượng thực dùng sau lọc ở từng mốc cắt nằm trong `experiments/final_*/dataset/cutoff_counts.csv` (Bảng 4 của báo cáo). Checksum đầu vào và đầu ra nằm trong `run_manifest.json`.

## Cấu trúc

```text
config_final.json        cấu hình: mốc cắt, chia tập, lưới tham số, seed, ngân sách
requirements-final.txt   phiên bản thư viện
src/final/
  cvss_calc.py           chuẩn hóa vector, công thức CVSS v2/v3.x
  pit_build.py           phát lại NVD history → panel point-in-time (+ bộ giữa kỳ, CVE cũ)
  metrics_final.py       recall/precision@budget, AP, nDCG, workload, bootstrap ghép cặp, cận hòa điểm, McNemar, Holm, ECE, decision curve
  evaluate_final.py      tuning trên validation → đóng băng → test, ổn định, seed, ablation, SHAP, 4 tập dữ liệu
  vendor_risk.py         thay thế Fig. 21 (vendor thay cho county)
  figures.py             13 hình PNG
  run_final.py           điểm vào một lệnh + manifest
tests/test_final.py      20 test mới
```

## Kết quả chính (test 2026-06…09, 92 lượt dương)

| Chính sách | Recall@5% [KTC 95%] | AP |
|---|---|---|
| PITRank-GBM | 0,508 [0,406; 0,607] | 0,012 |
| Hồi quy logistic | 0,479 [0,383; 0,580] | 0,020 |
| CVSS (point-in-time) | 0,408 [0,309; 0,512] | 0,007 |
| EPSS | 0,323 [0,232; 0,424] | 0,004 |
| CVSS snapshot (rò rỉ, như giữa kỳ) | 0,464 [0,358; 0,561] | 0,008 |

PITRank-GBM hơn EPSS và các tổ hợp tuyến tính dựa trên EPSS có ý nghĩa thống kê (McNemar + Holm, p ≤ 0,042). Chưa có ý nghĩa so với CVSS và LR. Đọc phần hạn chế trong báo cáo trước khi dùng kết quả.
