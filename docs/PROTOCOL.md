# Giao thức thực nghiệm DT137

## Phạm vi và thời điểm

Đơn vị đánh giá là CVE trong hai feed NVD 2025 và 2026 được cung cấp. Cutoff là cuối ngày 17/06/2026 UTC; cửa sổ nhãn kết thúc cuối ngày 24/09/2026 UTC. EPSS được lấy từ snapshot có ngày trùng cutoff. Đây là nghiên cứu hồi cứu về thời điểm được thêm vào KEV, không phải nghiên cứu thời điểm khai thác đầu tiên trên toàn Internet.

Giao thức này được hoàn thiện sau khi kết quả ban đầu đã tồn tại. Các tiêu chí và biến thể bổ sung là hậu nghiệm; không tuyên bố đã đăng ký trước hay chưa nhìn nhãn kiểm tra. Một đánh giá xác nhận trong tương lai cần khóa giao thức trước cửa sổ nhãn mới.

## Câu hỏi và giả thuyết

- RQ1: Thêm EPSS percentile vào CVSS có cải thiện khả năng tìm future KEV với ngân sách K cố định không?
- RQ2: Thêm KEV đã biết ảnh hưởng thế nào đến hàng đợi gồm tất cả CVE và hàng đợi chỉ gồm CVE chưa có trong KEV?
- RQ3: Kết quả nhạy thế nào với trọng số, phá hòa và nguy cơ CVSS cập nhật sau cutoff?
- H1: CVSS+EPSS có Recall@100 cao hơn CVSS và workload để đạt 50% recall thấp hơn trên cùng tập ứng viên.
- H2: Thưởng điểm cho KEV đã biết có thể chiếm vị trí đầu danh sách khi mục tiêu đánh giá là phát hiện KEV mới.
- H3: Thứ tự kết quả không nhất thiết bền vững khi đổi trọng số hoặc quần thể ứng viên.

## Thiết kế

Tất cả chính sách dùng cùng tập ứng viên trong mỗi cohort. Chính sách có trọng số đọc `config.json`. Điểm tuyến tính dùng CVSS/10, EPSS percentile và cờ KEV trước cutoff. Điểm tích `CVSS_X_EPSS` dùng CVSS/10 nhân xác suất EPSS. Điểm tích chỉ là biến thể cấp CVE lấy cảm hứng từ cách kết hợp severity và probability; không tái tạo chỉ số tổng hợp cấp county của bài báo.

Ba seed 42, 123 và 2026 chỉ thay đổi phá hòa thông qua SHA256(seed_CVE). Nếu điểm chính khác nhau, seed không thay đổi thứ tự. Không coi ba seed là ba quần thể độc lập, không gộp 24 CVE thành 72 quan sát độc lập.

Các cohort: (1) tất cả ứng viên; (2) loại KEV đã biết trước cutoff; (3) chỉ giữ bản ghi không cập nhật sau cutoff. Cohort (3) có thể không còn nhãn dương: xuất trạng thái không đánh giá được, không ghi Recall=0. K = 10, 25, 50, 100. Không chọn seed có kết quả tốt nhất.

## Metric

Recall@K = số future KEV trong K vị trí đầu / tổng future KEV của cohort. DCG@K = tổng y_i/log2(i+1), i bắt đầu từ 1. IDCG dùng min(K, tổng nhãn dương toàn cohort), không dùng số nhãn dương tình cờ nằm trong top K. nDCG = DCG/IDCG.

Workload50 là vị trí đầu tiên mà số future KEV tích lũy đạt ceil(0,5 × tổng nhãn dương). Đây là số CVE phải xem xét trong mô hình, chưa phải giờ công hay số máy cần vá. Nếu cohort không có nhãn dương, cả recall, nDCG và workload không xác định.

## Bất định và tiêu chí kết luận

Xuất khoảng Wilson 95% của Recall@K riêng theo seed. Đây là mô tả có điều kiện trên snapshot, dựa trên giả định độc lập giữa CVE. Các CVE cùng sản phẩm/chiến dịch có thể phụ thuộc, làm khoảng này đánh giá thấp bất định thực tế.

So sánh với CVSS bằng kiểm định McNemar chính xác trên chỉ báo hit/miss ghép cặp của từng future KEV. Hiệu chỉnh Holm trên toàn bộ các phép so sánh được xuất. Kiểm định đánh giá khác biệt coverage, không kiểm định trực tiếp nDCG hoặc workload. Công bố mọi giá trị p, không chỉ giá trị đạt ngưỡng.

Một khác biệt chỉ được gọi là cải thiện mô tả nếu dấu của thay đổi metric phù hợp. Muốn tuyên bố bằng chứng thống kê cần p sau hiệu chỉnh < 0,05 và phải thảo luận giả định, sự phụ thuộc và giới hạn snapshot. Không suy diễn kiểm định này thành ưu thế triển khai thực tế hoặc vượt bài báo.

## Phân tích bổ sung và giới hạn

So sánh CVSS_EPSS_625_375 với CVSS_EPSS_KEV để giữ tỉ lệ 5:3 giữa hai thành phần không phải KEV. Cặp 70:30 và 50:30:20 đồng thời thay đổi trọng số CVSS, nên riêng cặp đó chưa cô lập tác động KEV. Trong cohort chưa có KEV, cờ KEV luôn bằng 0; hai chính sách 62,5:37,5 và 50:30:20 tương đương về thứ tự, trừ sai khác dấu phẩy động có thể xuất hiện ở trường hợp biên.

NVD tải sau cutoff không cung cấp lịch sử điểm CVSS tại cutoff. Không thể khôi phục lịch sử thật chỉ bằng mã hiện có. Cờ lastModified là tín hiệu rủi ro theo bản ghi, không chứng minh điểm CVSS bị đổi. Loại toàn bộ nhóm bị cờ cũng có thể loại có hệ thống các positive, tạo thiên lệch chọn mẫu. Cần NVD snapshot lịch sử hoặc lịch sử thay đổi từng metric cho nghiên cứu xác nhận.
