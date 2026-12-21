# Phiếu tái lập có chọn lọc DT137

## Bài báo nền

Charles Harry, Ido Sivan-Sevilla, Mark McDermott (2025). *Measuring the size and severity of the integrated cyber attack surface across US county governments*. Journal of Cybersecurity 11(1), tyae032. DOI: https://doi.org/10.1093/cybsec/tyae032 .

Tóm tắt từ bài gốc: nghiên cứu đo bề mặt tấn công chính quyền county bằng OSINT. Pipeline nối domain/IP, dịch vụ, CPE có phiên bản, CVE, CVSS và EPSS qua Censys, Shodan, NVD và FIRST. Quan sát gồm 42.735 thiết bị, 3.095 county; phần CVE chỉ bao phủ 1.003 county. Chỉ số rủi ro county bằng trung bình CVSS nhân trung bình EPSS. Phép đánh giá gồm số lượng, mật độ CVE và tương quan; mật độ CVE không đại diện đầy đủ cho khả năng khai thác. Giới hạn tác giả nêu gồm thiếu dữ liệu, chỉ thấy tài sản công khai, dịch vụ có thể được cấu hình an toàn, và CPE có thể vẫn phản ánh phiên bản cũ dù đã vá/backport. Nguồn: các mục Methodology, Quantification of cyber risk per county và Limitations tại https://academic.oup.com/cybersecurity/article/11/1/tyae032/7959399 .

## Mục tiêu tái lập và giả định của DT137

DT137 tái lập có chọn lọc thao tác nối CVE với severity và exploitability, sau đó chuyển sang bài toán ranking cấp CVE. Không có dữ liệu domain/IP/county nguyên bản nên không tái lập bản đồ, tương quan địa lý hay kết quả thống kê county. Không so sánh trực tiếp nDCG của DT137 với chỉ số rủi ro county.

Giả định thực nghiệm: các ID CVE nối chính xác qua ba nguồn; EPSS tại cutoff có thể dùng làm đặc trưng; ngày dateAdded phân biệt KEV đã biết với KEV được bổ sung về sau; chi phí xem xét mỗi CVE được coi như nhau khi tính workload. Giả định về CVSS tại cutoff chưa xác minh được vì NVD là snapshot muộn. Nhãn KEV không bao phủ mọi vụ khai thác.

## Công thức và pipeline của bài làm

1. Kiểm tra SHA256 bốn file nguồn theo manifest.
2. Đọc NVD, chuẩn hóa ID, loại trùng theo lastModified mới nhất, ghi lý do loại.
3. Giữ CVE công bố đến cutoff, chưa bị REJECTED và có CVSS, EPSS hợp lệ.
4. Nối EPSS ngày 17/06/2026, tách historical_kev và future_kev theo dateAdded.
5. Tính điểm, xếp hạng và đánh giá mọi seed trên từng cohort.

Điểm tuyến tính: S = a × CVSS/10 + b × EPSS_percentile + c × historical_kev. Trọng số a,b,c là lựa chọn của bài làm, không phải trọng số chính thức do FIRST, NIST hay CISA quy định. Điểm tích CVSS_X_EPSS = CVSS/10 × EPSS_probability là biến thể cấp CVE, không gọi là tái lập nguyên vẹn phép tổng hợp county. Hệ số 1/10 chỉ đổi thang điểm của tích và không đổi thứ tự.

## Câu hỏi, giả thuyết và kết quả mục tiêu

RQ1: bổ sung EPSS có cải thiện ranking so với CVSS-only? RQ2: KEV đã biết ảnh hưởng ra sao khi đánh giá future KEV? RQ3: kết quả có ổn định khi đổi trọng số, seed và cohort?

H1: CVSS+EPSS tăng Recall@100 và giảm workload50 trên cùng cohort. H2: điểm thưởng historical KEV có thể làm giảm coverage future KEV ở top K. H3: mức cải thiện phụ thuộc vào trọng số và tập ứng viên. Đây là các giả thuyết được diễn đạt trong giai đoạn hoàn thiện sau khi đã có kết quả ban đầu, không phải đăng ký trước.

Metric mục tiêu: Recall@K, nDCG@K, workload50; K = 10,25,50,100. Baseline là CVSS-only. Chạy ba seed 42,123,2026 để kiểm tra phá hòa. Báo cáo khoảng Wilson theo seed và kiểm định cặp có hiệu chỉnh Holm. Không dùng accuracy làm thước đo chính.

## Ít nhất năm điểm cần tái lập hoặc kiểm tra thêm

Các điểm dưới đây là kế hoạch/nhận định phương pháp của DT137, không quy tất cả thành phát biểu của tác giả bài báo:

1. **Snapshot thời gian:** lưu ngày và phiên bản EPSS, thời điểm feed NVD, checksum. Ngày tải gốc chưa được ghi nhận phải để là chưa biết.
2. **Chất lượng join:** kiểm tra trùng ID, giá trị thiếu và miền điểm; bảng bị loại phải truy vết được.
3. **Độ bao phủ:** cohort chỉ gồm feed năm 2025 và 2026. Không suy rộng thành mọi CVE lịch sử hoặc mọi tài sản của tổ chức.
4. **Đơn vị đánh giá:** phân biệt CVE, thiết bị và county; không dùng chỉ số cấp CVE để khẳng định tái lập kết quả địa lý.
5. **Rò rỉ thời gian:** lastModified là cờ theo bản ghi; cần lịch sử CVSS thật để xác nhận point-in-time.
6. **Nhãn thiếu:** chưa vào KEV trong cửa sổ không đồng nghĩa chưa bị khai thác. Cần dữ liệu khai thác bổ sung nếu muốn đánh giá điều đó.
7. **Trọng số và ablation:** cặp 70:30 với 50:30:20 thay đổi nhiều thành phần. Bổ sung 62,5:37,5 để giữ tỉ lệ CVSS:EPSS bằng 5:3 khi bỏ KEV.
8. **Chi phí triển khai:** workload đếm CVE, chưa có giờ công, số asset, downtime hoặc mức quan trọng nghiệp vụ.

## Ánh xạ kết quả và đóng góp riêng

| Thành phần | Tình trạng trong DT137 | Bằng chứng |
|---|---|---|
| Nối CVE với CVSS/EPSS | Tái lập thao tác ở cấp CVE | src/prepare_data.py |
| Kết hợp severity và probability | Biến thể tích cấp CVE | CVSS_X_EPSS trong cấu hình |
| Tổng hợp county và bản đồ địa lý | Ngoài phạm vi, thiếu dữ liệu tương ứng | Không báo số liệu thay thế |
| Ranking có historical KEV | Phần mở rộng | src/evaluate.py |
| Kiểm soát thời gian và phân tích cohort | Phần mở rộng có giới hạn CVSS | data_audit.json, cohort_status.csv |
| Độ ổn định và bất định | Phần mở rộng | summary.csv, recall_intervals.csv, paired_tests.csv |

Kết quả cuối được sinh trong experiments/final_run và trình bày trong báo cáo. Kết luận có giá trị mô tả trên snapshot đã dùng. Không tuyên bố vượt bài báo vì bài toán, quần thể và metric khác nhau.

