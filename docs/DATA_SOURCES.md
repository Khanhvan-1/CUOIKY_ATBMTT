# Nguồn dữ liệu và điều kiện tái lập

Ngày rà soát tài liệu: 14/10/2026. Dữ liệu thực nghiệm giữ nguyên snapshot do người làm bài cung cấp, không cập nhật bằng feed hiện tại.

| Nguồn | Tài liệu chính thức | Cách dùng trong bài |
|---|---|---|
| NIST NVD | https://nvd.nist.gov/vuln/data-feeds | JSON 2.0 của năm 2025 và 2026; lấy ID, published, lastModified và CVSS |
| FIRST EPSS | https://www.first.org/epss/data | CSV gzip ngày 17/06/2026; cve, epss, percentile |
| CISA KEV | https://github.com/cisagov/kev-data | CSV được ghi là snapshot 24/09/2026 trong manifest; dùng cveID và dateAdded |

EPSS công bố dữ liệu miễn phí hằng ngày. Việc truy cập miễn phí không tự động chứng minh mọi quyền phân phối lại. Trang dữ liệu đã kiểm tra không chỉ rõ giấy phép dataset, vì vậy không tự gán CC-BY cho EPSS. Cần kiểm tra điều khoản FIRST tại thời điểm phân phối ngoài phạm vi môn học: https://www.first.org/about/policies/ .

Kho CISA KEV công bố giấy phép CC0 trong README và LICENSE: https://github.com/cisagov/kev-data/blob/develop/LICENSE . NVD được ghi công là nguồn NIST NVD; bản rà soát tự động không lấy được nội dung điều khoản NVD, nên chưa coi trường license_note cũ là giấy phép đầy đủ. Đường dẫn cần đối chiếu: https://nvd.nist.gov/general và https://www.nist.gov/open/license . Không thêm tuyên bố sở hữu đối với dữ liệu nguồn.

Manifest ghi SHA256 và schema. NVD 2025 có timestamp trong feed là 25/09/2026 03:00:50 UTC; feed 2026 là 24/09/2026 03:00:01 UTC. Đây là thời điểm của feed, không phải ngày tải. Ngày tải gốc không được ghi nhận nên không dựng lại từ mtime. EPSS có header `score_date:2026-06-17T12:03:21Z`, `model_version:v2026.06.15`. Nhãn snapshot KEV trong manifest chưa có commit hash hoặc chứng từ tải gốc để xác minh độc lập.

Muốn tái lập đúng số liệu, dùng các file đi kèm có checksum khớp. Feed NVD hiện tại thay đổi theo thời gian, tải cùng URL không đảm bảo có cùng byte. `prepare_data.py` là script chuẩn bị từ dữ liệu gốc; không cần kết nối mạng. Nếu thiếu snapshot, lấy lại bản lưu đã dùng thay vì thay im lặng bằng dữ liệu mới.

Các file EPSS 01/06 và 24/09 cùng các pipeline cũ được nén vào bản lưu `archive/legacy_before_cleanup.zip`; luồng chính chỉ cần snapshot EPSS 17/06. Bản manifest gốc đầy đủ nằm trong bản lưu. Không phát hành lại toàn bộ dữ liệu trên dịch vụ công cộng từ tác vụ này.
