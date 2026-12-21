# Mô hình đe dọa và giới hạn tin cậy

## Tài sản và ranh giới

Tài sản cần bảo vệ là tính toàn vẹn của dữ liệu, cấu hình, mã, thứ tự CVE và kết luận thực nghiệm. Ranh giới đầu tiên nằm giữa nguồn công khai và file cục bộ. Ranh giới thứ hai nằm giữa dữ liệu đầu vào và mã xử lý. Ranh giới thứ ba nằm giữa đặc trưng biết tại cutoff và nhãn quan sát về sau.

SHA256 phát hiện thay đổi so với manifest được cung cấp, không chứng thực độc lập nguồn gốc một file nếu kẻ sửa file cũng sửa được manifest. Mỗi lần chạy lưu bản cấu hình, manifest đầu vào, hash mã và hash artifact để đối chiếu. Các giá trị từ dữ liệu không được thực thi như Python, shell hay công thức Excel. CVE ID phải khớp mẫu và không được trùng.

## Trường hợp lỗi

| Tình huống | Xử lý | Kiểm chứng |
|---|---|---|
| File nguồn bị sửa | Dừng khi SHA256 khác | Test sửa nội dung sau khi tạo manifest |
| Đường dẫn manifest vượt thư mục dự án | Từ chối đường dẫn | Test `../outside.csv` |
| Nhãn tương lai lọt vào score | Score chỉ đọc đặc trưng cho phép | Test đảo nhãn không đổi score/thứ tự |
| NaN, infinity, điểm ngoài miền | Từ chối hoặc ghi lý do loại trong bước chuẩn bị | Negative tests miền số |
| CVE trùng sau join | Dừng xác thực | Test trùng CVE |
| Ngày EPSS không đúng cutoff | Dừng ngay | Integration test đổi cutoff |
| Không còn nhãn dương | Xuất trạng thái không đánh giá được | Test cohort sau khi lọc |
| Thư mục output có sẵn kết quả | Từ chối ghi đè | Kiểm tra tại CLI |

## Leakage và mất cân bằng

Không huấn luyện mô hình nên không tạo train/test split ngẫu nhiên. Phân tách chính là thời gian của EPSS và KEV. Không dùng future_kev hay kev_date_added làm thành phần điểm. Nguy cơ lịch sử CVSS chưa giải quyết được vì thiếu dữ liệu tại cutoff; phải xuất hiện trong kết luận.

Chỉ 24/68.286 CVE là nhãn dương trong tập hiện có. Nhãn âm có nghĩa chưa thấy được thêm vào KEV trong cửa sổ, không chứng minh chưa bị khai thác. Vì vậy không dùng accuracy như tiêu chí thành công. Biến thể trọng số là khảo sát có kiểm soát, không phải mô hình đã được tối ưu và kiểm chứng ngoài mẫu.

## Privacy và đạo đức

Chỉ đọc bộ dữ liệu CVE công khai đã cung cấp. Chương trình chính chạy offline, không quét IP, không đăng nhập dịch vụ bên ngoài, không khai thác lỗ hổng. Không dựng danh sách mục tiêu county từ bài báo. Metadata môi trường không ghi hostname, username, biến môi trường hay token. Không đưa mô tả tự do từ NVD/KEV vào bảng demo; chỉ xuất ID và các trường số đã kiểm tra.

Nếu mở rộng sang tài sản thật, cần kiểm kê phạm vi được phép và dữ liệu về mức quan trọng tài sản, tình trạng vá, phơi lộ dịch vụ. Ranking CVE toàn cầu hiện tại chưa đủ để ra quyết định vá cho một tổ chức cụ thể.
