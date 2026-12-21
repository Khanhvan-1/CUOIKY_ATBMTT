# Báo cáo PowerPoint và demo trực tiếp

Dùng `output/Bao_cao_demo_DT137.pptx` (11 slide), sau đó chuyển sang Terminal. PDF là tài liệu bổ sung. Điền tên, MSSV và lớp trước khi báo cáo.

## Chuẩn bị và chạy

Cần Python 3.12 và bốn nguồn dữ liệu có sẵn. Không cần Internet hoặc cài thư viện. Chạy thử trên máy sẽ dùng để báo cáo:

```powershell
cd D:\ATHTTT\GK\DT137
.\demo.cmd
```

Nếu máy chưa nhận lệnh python, truyền đường dẫn Python 3.12 bằng tham số `-Python`.

## Trình bày trước thầy

1. Trình bày slide 1–10: bài toán, dữ liệu, công thức, kết quả và giới hạn. Số liệu trên slide lấy từ bản `final_run` đã kiểm chứng.
2. Tới slide 11, chuyển sang Terminal và chạy lệnh trên. Đây là chạy lại pipeline từ dữ liệu gốc.
3. Trong lúc chờ khoảng 1–2 phút, giải thích checksum, kiểm thử, xử lý dữ liệu và xếp hạng. Thời gian tùy máy.
4. Khi xong, chỉ bảng ba chính sách: Recall@100, nDCG và số hit trung bình. Ba seed chỉ thay đổi phá hòa.
5. Giải thích top 10 CVE vừa tạo: ID, điểm tổng, CVSS, xác suất EPSS và historical KEV. Công thức cộng dùng percentile; cột EPSS hiển thị là xác suất tham khảo.
6. Copy đường dẫn sau `RESULT FOLDER`. Mở `summary.csv`, `workloads.csv` và `tests.log` trong đúng thư mục đó để show kết quả mới.

Kết quả nằm trong `experiments/demo_<thời_gian>/`. Bảng so sánh, top CVE và biểu đồ dùng cùng cohort `all_candidates`.

## Giải thích kết quả

Recall@100 = 12,5% tương ứng tìm được 3 trong 24 future KEV. Số hit trung bình có thể không nguyên vì tổng hợp ba seed. Historical KEV có thể chiếm top K nhưng không được tính là future KEV; không kết luận KEV vô ích trong quy trình vá thực tế.

CVSS lấy từ NVD snapshot muộn. Cả 24 future KEV nằm trong nhóm bản ghi sửa sau cutoff; chưa xác minh được điểm CVSS lịch sử tại cutoff.

## Xem kết quả có sẵn khi thiếu thời gian

```powershell
python -X utf8 src/demo.py --cohort all_candidates --top 10
```

Phải nói rõ đây là kết quả chạy trước; lệnh này không chạy lại thực nghiệm. Hình thức người dùng đã xác nhận là PPT và demo trực tiếp, không cần chuẩn bị video thay thế.
