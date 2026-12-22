# Kịch bản thuyết trình DT137 – nói gì ở từng slide

**Thời lượng:** khoảng 11 phút nói (14 slide) + 3 phút demo, sau đó hỏi đáp. Mỗi slide ghi thời gian gợi ý.

**Cách dùng:** đọc to vài lần cho quen, không cần thuộc từng chữ. Lời nói của từng slide đã được chép vào phần **Notes** của file PowerPoint. Khi trình chiếu, bấm **Alt+F5** (Presenter View) thì chỉ mình thấy Notes, thầy không thấy.

**Bốn ý phải nói được dù quên hết:**

1. Bài giữa kỳ bị **rò rỉ thời gian**. Cuối kỳ em dựng lại dữ liệu **đúng tại từng thời điểm** từ lịch sử NVD.
2. Trên tập chính D1, PITRank-GBM bắt được **khoảng 51%** CVE sắp vào KEV khi chỉ vá 5% danh sách, hơn EPSS có ý nghĩa thống kê, nhưng **chưa chắc hơn CVSS**.
3. Em chạy **6 baseline + mô hình trên 5 tập dữ liệu** (D1 là tập chính, D2–D5 là tập liên quan) với mô hình đã khóa, để xem mô hình có tốt trên dữ liệu khác không.
4. Mọi thứ là **dữ liệu thật, công khai**, có link; chọn tham số trên validation rồi **đóng băng**, chạy lại bằng **một lệnh**.

---

### Slide 1 – Bìa (15 giây)
Em chào thầy và các bạn. Em là Nguyễn Hưng Văn Khánh. Đề tài cuối kỳ của em là ưu tiên vá lỗ hổng CVE theo dữ liệu điểm-thời-gian, dùng CVSS, EPSS và CISA KEV. Đây là bản nâng cấp từ bài giữa kỳ.

### Slide 2 – Tóm tắt bài báo (1 phút)
Bài báo gốc của em là của Harry và cộng sự, đăng trên Journal of Cybersecurity năm 2025.
Vấn đề họ đặt ra: chính quyền các county ở Mỹ để lộ rất nhiều thiết bị ra Internet, nhưng chưa ai đo xem bề mặt tấn công đó lớn và nguy hiểm cỡ nào. Họ quét hơn 42 nghìn thiết bị của 3.095 county, rồi ghép phiên bản phần mềm với lỗ hổng trên NVD.
Rủi ro họ tính bằng trung bình CVSS nhân trung bình EPSS, nói nôm na là lỗ hổng nặng cỡ nào nhân với khả năng bị đánh thật.
Điểm yếu là họ chỉ chấm điểm một lần và không kiểm tra lại xem lỗ hổng điểm cao có bị khai thác thật không. Bài của em làm đúng phần kiểm chứng đó.

### Slide 3 – Hình 1: kết quả trên 5 tập dữ liệu (40 giây)
Đây là hình tóm tắt kết quả của cả đề tài. Mỗi nhóm cột là một tập dữ liệu, mỗi cột là một mô hình. Cột xanh đậm là mô hình của em, PITRank-GBM.
Con số là Recall ở 5%: nếu chỉ vá 5% danh sách thì bắt được bao nhiêu phần CVE sắp bị khai thác.
Trên tập chính D1, mô hình của em cao nhất, 0,508. Trên các tập khác thì có tập đứng nhì, và có tập chưa tốt. Em sẽ nói rõ ở phần kết quả.

### Slide 4 – Bảng 1: các tập dữ liệu (50 giây)
Đây là 5 tập dữ liệu em dùng. D1 là tập chính của đề tài, dựng từ dữ liệu NVD, EPSS, KEV.
D2 đổi thời gian và đổi nhãn thành 180 ngày. D3 là chính bộ dữ liệu bài giữa kỳ. D4 là các CVE cũ năm 2023–2024, mô hình chưa từng học. D5 đổi hẳn nguồn nhãn: không dùng KEV mà dùng việc có exploit công khai trên Exploit-DB.
Mục đích là kiểm tra mô hình không chỉ chạy tốt trên dữ liệu của em mà còn trên dữ liệu khác. Tất cả đều lấy từ nguồn công khai, link em để trong báo cáo.

### Slide 5 – Khoảng trống nghiên cứu (50 giây)
Từ bài giữa kỳ và các bài liên quan, em thấy mấy khoảng trống.
Về dữ liệu: giữa kỳ em lấy CVSS tải tháng 9 để chấm mốc tháng 6, mà 11.331 bản ghi đã bị sửa sau mốc đó, tức là vô tình nhìn trước tương lai. Lại chỉ có một mốc và 24 nhãn dương.
Về đánh giá: trọng số tự đặt, không có validation, không có khoảng tin cậy, không kiểm định, và chưa thử trên tập dữ liệu khác.

### Slide 6 – Mục tiêu (40 giây)
Em đặt bốn mục tiêu. Một là dựng bộ dữ liệu đúng theo thời gian. Hai là mô hình PITRank đoán CVE nào vào KEV trong 90 ngày. Ba là đánh giá công bằng: chọn mọi thứ trên validation rồi khóa lại mới chạy test. Bốn là chạy thêm trên các tập dữ liệu liên quan để xem mô hình có tổng quát không.

### Slide 7 – Dữ liệu và phân phối (50 giây)
Dữ liệu lấy từ NVD, EPSS, CISA KEV, Exploit-DB và Metasploit. Mỗi dòng là một CVE tại một mốc cắt. Nhãn bằng 1 nếu CVE đó vào KEV trong 90 ngày sau mốc.
Em chia theo thời gian: train năm 2025, validation đầu 2026, test từ tháng 6 đến tháng 9 năm 2026. Tập test có hơn 358 nghìn dòng mà chỉ 92 lượt dương, nên dữ liệu cực kỳ mất cân bằng. Giữa các tập em bỏ trống 2 tháng để nhãn không chồng lên nhau.

### Slide 8 – Xây dựng dữ liệu (50 giây)
Điểm quan trọng nhất là dựng dữ liệu đúng thời điểm. Điểm CVSS trên NVD bị sửa liên tục, nên em phát lại gần 1,2 triệu sự kiện lịch sử để biết đúng ngày đó điểm là bao nhiêu.
Bản dựng lại khớp 99,57% với bản NVD tải về, nên đáng tin. Hình này cho thấy mốc càng cũ thì CVSS càng bị sửa nhiều; 17,6% CVE dương bị đổi điểm. Nếu dùng bản tải sau là gian lận vô tình.

### Slide 9 – Mô hình và baseline (50 giây)
Đây là kiến trúc PITRank: dữ liệu theo thời điểm, bốn nhóm đặc trưng, gradient boosting, rồi xếp hạng theo ngân sách vá.
Em so với 6 baseline: CVSS, EPSS, công thức CVSS nhân EPSS của bài báo gốc, luật tầng, CVSS cộng EPSS cộng exploit, và hồi quy logistic.
Ngưỡng và tham số chọn trên validation rồi khóa lại. Khi chạy các tập D2 đến D5, em không chỉnh gì thêm.

### Slide 10 – Kết quả trên tập chính D1 (1 phút)
Trên tập test của D1, mô hình của em bắt được 0,508 khi chỉ vá 5%, khoảng tin cậy từ 0,406 đến 0,607, tức là khoảng một nửa số CVE sắp bị khai thác.
Kiểm định McNemar có hiệu chỉnh Holm cho thấy mô hình hơn EPSS có ý nghĩa. Còn so với CVSS và hồi quy logistic thì chưa đủ bằng chứng, em nói thật là chưa dám khẳng định.

### Slide 11 – Kết quả trên các tập dữ liệu khác (1 phút)
Đây là phần quan trọng: chạy cùng mô hình đã khóa trên các tập khác.
Mô hình của em nhất ở D1 và nhì ở D2, D3. Ở D3 là dữ liệu giữa kỳ, mô hình bắt 16 trên 24 CVE, cao hơn hẳn CVSS và EPSS. Ở D2 và D5, mô hình có AP cao nhất, tức là xếp hạng tổng thể tốt nhất.
Ở D4 là CVE cũ thì mô hình kém hơn EPSS, vì mô hình chỉ học trên CVE mới. Em ghi rõ đây là hạn chế.
Kết luận: mô hình học máy tốt trên phần lớn các tập, không chỉ trên dữ liệu của em.

### Slide 12 – Ma trận nhầm lẫn và độ ổn định (40 giây)
Tại ngưỡng đã khóa, mô hình bắt đúng 61 lượt, bỏ sót 31. Nó báo nhầm khá nhiều vì nhãn dương quá hiếm. Trong vá lỗi, bỏ sót một lỗ hổng bị khai thác đắt hơn nhiều so với báo nhầm, nên em ưu tiên recall.
Chạy 10 seed thì kết quả khoảng 0,50 cộng trừ 0,016, khá ổn định.

### Slide 13 – So sánh với bài báo gốc (50 giây)
So với bài báo gốc: bài báo không kiểm chứng với khai thác thật, còn em kiểm chứng bằng KEV và Exploit-DB, trên 20 mốc và 5 tập dữ liệu.
Công thức CVSS nhân EPSS của bài báo bắt 36,2%, mô hình của em bắt 50,8%. Nhưng sau hiệu chỉnh Holm thì chưa khẳng định chắc. Em cũng làm bộ ghép CPE sang CVE mà tác giả đề xuất.
Bài báo hơn em ở chỗ họ đo thiết bị thật của 3.095 county.

### Slide 14 – Kết luận (40 giây)
Tóm lại, em đã có bộ dữ liệu đúng theo thời gian, mô hình bắt được khoảng một nửa CVE nguy hiểm khi chỉ vá 5%, và đã chạy trên 5 tập dữ liệu.
Hạn chế là ít nhãn dương, chưa hơn CVSS có ý nghĩa, và chưa tốt trên CVE cũ. Hướng tới em sẽ học thêm dữ liệu cũ và thêm nguồn khai thác thật.
Em xin cảm ơn thầy đã lắng nghe. Sau đây em xin demo chạy bằng lệnh.

---

## Demo – làm từng bước

**Chuẩn bị trước giờ báo cáo:** mở PowerShell, gõ `cd D:\ATHTTT\GK\DT137`. Chạy thử các lệnh dưới đây một lần cho chắc.

1. Gõ lệnh kiểm thử. Lệnh chạy khoảng 10 giây:

   `python -X utf8 -m unittest discover -s tests -v`

   Nói: "Đây là 45 unit test, trong đó có test kiểm tra không có dữ liệu tương lai lọt vào mốc cắt. Tất cả đều OK."
2. Gõ lệnh demo. Lệnh in kết quả ngay:

   `python -X utf8 src/final/demo_final.py --top 10`

   Nói: "Đây là bảng kết quả, kiểm định McNemar và top 10 CVE mà mô hình xếp hạng cao nhất ở mốc 2026-09-01, kèm CVSS, EPSS và nhãn thật."
3. **Không chạy lệnh huấn luyện lại** trong giờ báo cáo (khoảng 7 phút), cũng không chạy lại lệnh đánh giá 5 tập (khoảng 10 phút). Nếu thầy muốn xem thì nói: "Lệnh `python -X utf8 src/final/run_final.py` chạy lại toàn bộ; lệnh `python -X utf8 src/final/cross_dataset.py` chạy lại phần 5 tập dữ liệu."
4. Nếu thầy hỏi một con số lấy ở đâu, chạy `python -X utf8 tools/kiem_tra_so_lieu.py` và chỉ dòng tương ứng. Chi tiết xem file `Nguon_goc_so_lieu.docx`.

## Nếu bị hỏi – tờ nhắc 1 trang

Bảng/hình nào lấy ở đâu, xem chi tiết trong **output/Nguon_goc_so_lieu.docx**.

| Thầy hỏi | Trả lời ngắn |
|---|---|
| Dữ liệu lấy ở đâu, có thật không? | NVD https://nvd.nist.gov/vuln/data-feeds, lịch sử NVD https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`), EPSS https://www.first.org/epss/data, CISA KEV https://github.com/cisagov/kev-data, Exploit-DB https://gitlab.com/exploit-database/exploitdb, Metasploit https://github.com/rapid7/metasploit-framework. Checksum trong `data/extra/extra_manifest.csv`. |
| 5 tập dữ liệu khác nhau thế nào? | D1 tập chính (KEV 90 ngày); D2 khác thời gian và nhãn 180 ngày; D3 bộ giữa kỳ; D4 CVE cũ 2023–2024, không trùng CVE với D1; D5 nhãn khác: có exploit trên Exploit-DB. Số liệu trong `experiments/cross_dataset_20261207T072426Z/`. |
| Có chỉnh mô hình cho từng tập không? | Không. Tham số khóa từ validation của D1 (`frozen_params.json`); D1 chạy lại ra đúng y kết quả chính thức. |
| Số 0,508 lấy ở đâu? | `results/test_metrics.csv`, dòng GBM; trung bình 4 mốc test, khoảng tin cậy từ bootstrap 2.000 lần. |
| Vì sao GBM chưa chắc hơn CVSS? | So nhiều lần nên phải hiệu chỉnh Holm, p sau hiệu chỉnh > 0,05. Ít nhãn nên chưa đủ bằng chứng. |
| Vì sao D4 kém? | Mô hình học trên CVE mới; CVE cũ có phân phối khác, chỉ 11 lượt dương. Em ghi rõ là hạn chế. |
| Bài em hơn bài báo ở chỗ nào? | Kiểm chứng bằng nhãn thật trên 5 tập; ở 5%, CVSS×EPSS của bài báo bắt 36,2%, mô hình của em 50,8%. Bài báo hơn em ở phạm vi đo 3.095 county. |
| Chạy lại được không? | `python -X utf8 src/final/run_final.py` (khoảng 7 phút) và `python -X utf8 src/final/cross_dataset.py` (khoảng 10 phút). |

## Mẹo khi nói

- Nói chậm, nói kèm ý nghĩa của số: "0,508, tức là bắt được khoảng một nửa".
- Không biết câu hỏi thì nói thật: "Phần này em chưa kiểm tra, em xin ghi nhận để bổ sung." Đừng bịa.
- Nếu hết giờ, nhảy thẳng đến slide 10 (kết quả D1), slide 11 (5 tập dữ liệu) và slide 14 (kết luận).
