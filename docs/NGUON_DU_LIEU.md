# Nguồn dữ liệu của đề tài DT137 và link tải

Không có dữ liệu nào lấy từ Kaggle hay trang tổng hợp dữ liệu. Tất cả là dữ liệu công khai, tải trực tiếp từ nơi phát hành chính thức: hai cơ quan của chính phủ Mỹ (NIST, CISA), tổ chức FIRST, kho GitLab của OffSec và kho GitHub của Rapid7.

## 1. Bảng nguồn dữ liệu

| Dữ liệu | Ai cung cấp | Lấy ở đâu (loại nguồn) | Link | Số lượng | Dùng để làm gì |
|---|---|---|---|---|---|
| NVD CVE (2023–2026) | NIST, cơ quan tiêu chuẩn của chính phủ Mỹ | Website chính thức, mục Data Feeds | https://nvd.nist.gov/vuln/data-feeds | 31.520 / 39.384 / 45.311 / 63.170 CVE (năm 2023 / 2024 / 2025 / 2026) | Danh sách CVE, ngày công bố, điểm CVSS, CPE |
| Lịch sử thay đổi NVD | NIST | API chính thức của NVD (REST API 2.0) | https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`) | 241 lần gọi, khoảng 1,19 triệu bản ghi thay đổi (01/2025–12/2026) | Biết CVSS tại đúng ngày dự đoán (point-in-time), tránh dùng thông tin tương lai |
| EPSS | FIRST.org (tổ chức quốc tế về ứng cứu sự cố) | Website chính thức của FIRST; file theo ngày nằm trên kho lưu trữ chính thức của EPSS | https://www.first.org/epss/data ; https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz | 23 bản ngày 01 hằng tháng (01/2025–11/2026) + bản 17/06/2026; mỗi bản khoảng 270–340 nghìn CVE | Xác suất một CVE bị khai thác trong 30 ngày tới (đặc trưng) |
| CISA KEV | CISA, cơ quan an ninh mạng của chính phủ Mỹ | Kho GitHub chính thức của CISA (bản sao của danh mục trên website CISA) | https://github.com/cisagov/kev-data (trang gốc cisa.gov/known-exploited-vulnerabilities-catalog có thể chặn truy cập từ Việt Nam; mở link GitHub thay thế) | 1.814 CVE (bản tải ngày 05/12/2026); giấy phép CC0 | NHÃN: CVE đã bị khai thác thật (vào KEV trong 90/180 ngày) |
| Exploit-DB | OffSec (công ty làm Kali Linux) | Kho GitLab chính thức của Exploit-DB | https://gitlab.com/exploit-database/exploitdb | 47.182 mã khai thác, trong đó 30.278 có gắn CVE (27.932 CVE khác nhau) | Đặc trưng "đã có mã khai thác công khai" và nhãn của tập D5 |
| Metasploit | Rapid7 | Kho GitHub chính thức của Metasploit Framework | https://github.com/rapid7/metasploit-framework | 7.285 module, phủ 3.228 CVE | Đặc trưng "đã có module tấn công" |

> Lưu ý: trang cisa.gov có thể chặn truy cập từ Việt Nam (báo "Access Denied"). Khi đó mở link GitHub chính thức của CISA, https://github.com/cisagov/kev-data, là nơi đề tài thực sự tải dữ liệu KEV.

## 2. Link tải trực tiếp từng file

| Dữ liệu | Link file (đổi năm hoặc ngày để lấy bản khác) | Nằm ở đâu trong máy |
|---|---|---|
| NVD theo năm | https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2023.json.gz | `data/extra/nvd` (2023, 2024), `data/nvd/raw` (2025, 2026) |
| Lịch sử NVD | https://nvd.nist.gov/developers/vulnerabilities (endpoint API: `services.nvd.nist.gov/rest/json/cvehistory/2.0`) | `data/extra/nvd_history` |
| EPSS theo ngày | https://epss.empiricalsecurity.com/epss_scores-2026-06-01.csv.gz (bản mới nhất: https://epss.empiricalsecurity.com/epss_scores-current.csv.gz) | `data/extra/epss`, `data/epss/historical` |
| CISA KEV (CSV) | https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv | `data/extra/kev-data`, `data/kev/raw` |
| Exploit-DB | https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv | `data/extra/exploitdb` |
| Metasploit | https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json | `data/extra/metasploit` |

## 3. Cách tải và cách chứng minh

- Toàn bộ dữ liệu tải bằng lệnh `python -X utf8 tools/download_extra.py`, không tải tay.
- Script ghi link, ngày tải, số dòng và mã SHA256 của từng file vào `data/extra/extra_manifest.csv`. Dữ liệu giữa kỳ (NVD 2025/2026, EPSS 17/06/2026, KEV) được ghi tương tự trong `data_manifest.csv`. Nhờ đó chứng minh được file trong máy đúng là file đã tải.

## 4. Năm tập dữ liệu dùng để đánh giá

Cả năm tập đều dựng từ các nguồn ở mục 1. Mô hình được chạy trên tập chính và các tập liên quan, để xem có còn tốt trên dữ liệu khác hay không.

| Tập | Mô tả |
|---|---|
| D1 (tập chính) | CVE tại các mốc 06–09/2026, nhãn = vào KEV trong 90 ngày |
| D2 | Các mốc 04–06/2026, nhãn = vào KEV trong 180 ngày |
| D3 | Bộ dữ liệu giữa kỳ 17/06/2026 (baseline cũ) |
| D4 | CVE cũ công bố năm 2023–2024 (feed NVD 2023/2024), nhãn KEV 90 ngày |
| D5 | Nhãn khác: có mã khai thác trên Exploit-DB trong 90 ngày |

## 5. Vì sao không dùng dữ liệu của bài báo gốc

Bài báo (Harry và cs., Journal of Cybersecurity 2025, tyae032) tự quét 42.735 thiết bị của các county ở Mỹ bằng Shodan/Censys. Tác giả không công bố bộ dữ liệu này nên không tải được. Đề tài dùng đúng các nguồn công khai mà bài báo cũng dùng (NVD, EPSS), rồi thêm KEV, Exploit-DB và Metasploit để có nhãn "bị khai thác thật" mà kiểm chứng.

## 6. Câu trả lời ngắn khi thầy hỏi

"Dữ liệu em không lấy từ Kaggle. Em tải trực tiếp từ nguồn chính thức: NVD của NIST và KEV của CISA (chính phủ Mỹ), EPSS của FIRST, Exploit-DB trên GitLab của OffSec, Metasploit trên GitHub của Rapid7. Em tải bằng script, có ghi link, ngày tải và mã SHA256 từng file trong file manifest."
