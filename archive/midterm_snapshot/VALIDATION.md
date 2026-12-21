# Kiểm tra bộ bài cuối

Kiểm tra ngày 14/10/2026, dùng kết quả `experiments/final_run`.

- Pipeline hoàn tất từ bốn nguồn gốc; 18 kiểm thử đạt.
- Checksum của cả năm file mã, cấu hình và 18 artifact khớp bản chạy.
- 12 dòng tổng hợp ban đầu được tái tạo trong sai số 1e-12.
- Demo đọc offline chạy thành công với top 3 CVE.
- Báo cáo PDF có 22 trang; đã render và xem từng trang.
- Bản PowerPoint dùng để báo cáo có 11 slide; đã xem ảnh render, kiểm tra cấu trúc, hình học, Arial, dữ liệu biểu đồ nhúng và nhập lại bằng artifact-tool. Chi tiết ở `slides-demo.validation.json`. Chưa xác minh bằng ứng dụng Microsoft PowerPoint trực tiếp.
- Đã bỏ bản chạy thử, cache Python, ảnh render tạm và liên kết đến thư viện runtime dùng để xuất slide. Bốn nguồn dữ liệu, kết quả cuối và bản sao lưu ZIP vẫn được giữ.

## Phần cần người nộp xác nhận

Bổ sung tên, MSSV, lớp và thông tin giảng viên theo mẫu môn học. Có slide và kịch bản demo, chưa có video ghi hình. Cần xác nhận yêu cầu video với giảng viên nếu bắt buộc.

Dữ liệu CVSS lịch sử tại cutoff chưa được xác minh: cả 24 future KEV nằm trong nhóm bản ghi NVD sửa sau cutoff. Báo cáo giữ giới hạn này, không tuyên bố loại hết rò rỉ thời gian. Ngày tải gốc, commit KEV và điều khoản phân phối lại NVD/EPSS chưa được xác minh đầy đủ.
