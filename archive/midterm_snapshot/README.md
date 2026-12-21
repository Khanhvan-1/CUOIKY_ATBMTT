# DT137 - Ưu tiên CVE bằng CVSS, EPSS và CISA KEV

Bài thực nghiệm hồi cứu so sánh ranking CVE trên snapshot NVD 2025-2026, EPSS ngày 17/06/2026 và KEV được ghi nhận đến 24/09/2026. Bản hoàn thiện dùng một luồng chính, lưu mọi cấu hình và kết quả từng seed.

**Giới hạn cần đọc:** CVSS lấy từ snapshot NVD sau cutoff. Bản chạy tái lập được không đồng nghĩa đã chứng minh hết rò rỉ thời gian. Xem `docs/PROTOCOL.md` và phần giới hạn trong báo cáo.

## Mở bài và kết quả

**Báo cáo trước lớp:** dùng `output/Bao_cao_demo_DT137.pptx` (11 slide), sau đó chạy `powershell -File .\run_demo.ps1`. Lệnh chạy lại pipeline, hiện bảng so sánh và top CVE từ chính lần chạy mới, rồi in thư mục `experiments/demo_<thời_gian>/`. Xem `docs/DEMO.md`. Bản slide tám trang trước đó là bản tóm tắt cũ.

- `output/Bao_cao_DT137.pdf`: báo cáo 22 trang.
- `output/Bao_cao_DT137.md`: nội dung báo cáo dạng văn bản có thể sửa.
- `output/Bao_cao_demo_DT137.pptx`: bản báo cáo PowerPoint 11 slide dùng để trình bày và demo.
- `research_paper_summary.md`: phiếu tái lập và ánh xạ với bài báo.
- `docs/DEMO.md`: kịch bản trình bày bốn phút.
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

## Demo

Lệnh ngắn để chạy lại toàn bộ bài và hiển thị kết quả: `.\demo.cmd` (tại thư mục DT137). File này gọi `run_demo.ps1` với ExecutionPolicy Bypass chỉ trong tiến trình PowerShell vừa mở, không thay đổi chính sách lâu dài của máy.

```powershell
python -X utf8 src/demo.py --policy CVSS_EPSS --cohort unknown_at_cutoff --top 10
python -X utf8 src/demo.py --run experiments/my_new_run --policy CVSS --cohort all_candidates --seed 123 --top 10
```

Demo đọc kết quả đã lưu, không gọi API hoặc tác động hệ thống khác. `--top` chỉ hiển thị trong phạm vi top K đã lưu, mặc định tối đa 100. Các lượt xếp hạng đầy đủ được tính để lấy workload và rank của mọi future KEV.

## Cấu trúc tối giản

```text
src/
  core.py           xác thực, score, ranking, metric, khoảng tin cậy
  prepare_data.py   đọc raw, join, loại lỗi, tạo candidate và EDA
  evaluate.py       ma trận chính sách/cohort/seed, kiểm định, phân tích lỗi
  run_pipeline.py   manifest, test, điều phối, timing, metadata
  demo.py           xem top CVE từ kết quả đã chạy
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
