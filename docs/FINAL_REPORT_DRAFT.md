# Ưu tiên vá CVE theo dữ liệu điểm-thời-gian: bộ dữ liệu DT137-PIT-2025-2026 và mô hình PITRank

---

## 1. Khảo sát và khoảng trống nghiên cứu

### 1.1 Bối cảnh

Mỗi năm NVD công bố hàng chục nghìn CVE. Đội vận hành chỉ vá trước được một phần nhỏ, nên cần xếp hạng ưu tiên. Ba nguồn tín hiệu công khai phổ biến là: CVSS (mức nghiêm trọng kỹ thuật), EPSS (xác suất bị khai thác trong 30 ngày, do FIRST công bố [2], [3]) và danh mục CISA KEV (lỗ hổng đã bị khai thác thực tế). Bài báo nền [1] dùng tích *trung bình CVSS × trung bình EPSS* để đo rủi ro bề mặt tấn công của chính quyền county ở Mỹ.

Con số cụ thể cho thấy vì sao không thể vá hết. Theo các feed NVD JSON 2.0 mà nhóm đã tải, năm 2023 có 31.520 CVE, năm 2024 có 39.384, năm 2025 có 45.311 và năm 2026 (tính đến 24/09/2026) đã có 63.170 CVE. Trong khi đó, danh mục KEV (bản tải ngày 04/12/2026) chỉ thêm 187 CVE năm 2023, 186 năm 2024, 245 năm 2025 và 330 năm 2026. Như vậy mỗi năm có hàng chục nghìn lỗ hổng được công bố, nhưng chỉ vài trăm lỗ hổng được xác nhận là đã bị tấn công thật. Tỉ lệ này dưới 1%.

![CVE và KEV theo năm](../output/slide_figs/fig_cve_kev_per_year.png)

*Hình 1. Số CVE trong feed NVD và số CVE được thêm vào CISA KEV theo từng năm, 2023–2026.*

Với một đội vận hành nhỏ, câu hỏi thực tế không phải là "lỗ hổng này nặng cỡ nào" mà là "trong số hàng nghìn lỗ hổng mới tháng này, nên vá cái nào trước". Nếu chọn sai, đội sẽ tốn công vá những lỗ hổng không ai khai thác, trong khi bỏ qua đúng lỗ hổng sắp bị tấn công. Vì vậy bài toán của đề tài được đặt ở dạng **xếp hạng theo ngân sách**: với mỗi mốc thời gian, xếp toàn bộ CVE chưa bị khai thác theo mức ưu tiên, rồi xem nếu chỉ vá 1%, 5% hoặc 10% đầu danh sách thì bắt được bao nhiêu CVE sẽ vào KEV trong 90 ngày sau đó.

Bài giữa kỳ của DT137 đã làm một phiên bản đơn giản của bài toán này: một mốc cắt ngày 17/06/2026, điểm tuyến tính 70:30 giữa CVSS và EPSS. Khi xem lại, nhóm thấy kết quả giữa kỳ có nhiều điểm chưa chắc chắn, đặc biệt là việc dùng CVSS tải về tháng 9 để chấm cho mốc tháng 6. Bài cuối kỳ được xây dựng để sửa các điểm đó.

### 1.2 Các khái niệm và nguồn dữ liệu cơ bản

Phần này giải thích ngắn các khái niệm sẽ dùng xuyên suốt báo cáo.

**CVE (Common Vulnerabilities and Exposures).** Đây là mã định danh chung cho một lỗ hổng đã được công bố, có dạng CVE-năm-số, ví dụ CVE-2026-33824. Chương trình CVE do MITRE điều phối; mã được cấp bởi các tổ chức CNA (CVE Numbering Authority) như hãng phần mềm hoặc nhóm nghiên cứu [D9]. Một mã CVE chỉ nói "có lỗ hổng này", chưa nói lỗ hổng nặng hay nhẹ.

**NVD (National Vulnerability Database).** NVD do NIST (Mỹ) vận hành. NVD lấy danh sách CVE rồi bổ sung thông tin: điểm CVSS, danh sách sản phẩm bị ảnh hưởng dưới dạng CPE, loại điểm yếu CWE và các đường dẫn tham khảo. NVD công bố dữ liệu qua feed JSON theo năm và qua API [D1]. Điều quan trọng với đề tài là thông tin của một CVE trên NVD **thay đổi theo thời gian**: điểm CVSS có thể được thêm sau, bị sửa hoặc bị thay bằng phiên bản mới. NVD có API lịch sử thay đổi (CVE Change History) ghi lại từng lần sửa kèm thời điểm [D2]. Đề tài dùng API này để biết ở một ngày bất kỳ trong quá khứ, CVE có điểm bao nhiêu.

**CVSS (Common Vulnerability Scoring System).** CVSS là thang điểm 0–10 đo mức nghiêm trọng kỹ thuật của lỗ hổng, do FIRST quản lý [D7], [D8]. Điểm được tính từ một chuỗi vector mô tả các đặc điểm như: tấn công qua mạng hay phải ở gần (AV), độ khó (AC), có cần quyền trước không (PR), có cần người dùng thao tác không (UI) và mức ảnh hưởng đến tính bảo mật, toàn vẹn, sẵn sàng. Theo đặc tả, điểm 0,1–3,9 là thấp, 4,0–6,9 là trung bình, 7,0–8,9 là cao và 9,0–10,0 là nghiêm trọng. Hiện có các phiên bản 2.0, 3.0, 3.1 và 4.0. Một CVE có thể có nhiều vector cùng lúc: một do CNA chấm, một do NVD chấm. Spring và cs. [7] chỉ ra CVSS đo mức nghiêm trọng chứ không đo rủi ro bị khai thác, nên dùng CVSS làm điểm ưu tiên là dùng sai mục đích.

**EPSS (Exploit Prediction Scoring System).** EPSS do FIRST công bố mỗi ngày cho mọi CVE [D3]. Mỗi CVE có một xác suất bị khai thác trong 30 ngày tới và một percentile (vị trí so với các CVE khác). EPSS là mô hình học máy, được huấn luyện trên dữ liệu khai thác thực tế mà nhóm phát triển thu thập [2], [3]. Mô hình EPSS được cập nhật định kỳ: trong dữ liệu của nhóm, các file đầu năm 2025 ghi `model_version:v2023.03.01`, từ tháng 4/2025 ghi `v2025.03.14`. Người dùng không tự huấn luyện lại được EPSS.

**CISA KEV (Known Exploited Vulnerabilities).** KEV là danh mục do CISA (cơ quan an ninh mạng của Mỹ) duy trì, chỉ gồm các CVE đã có bằng chứng bị khai thác thật. Mỗi mục có ngày được thêm vào danh mục (`dateAdded`) [D4]. Đề tài dùng ngày này để làm nhãn: CVE được xem là dương nếu được thêm vào KEV trong 90 ngày sau mốc cắt. KEV là danh mục được chọn lọc kỹ nên rất ít mục, và CVE không có trong KEV chưa chắc là an toàn.

**Exploit-DB và Metasploit.** Exploit-DB là kho mã khai thác công khai do OffSec duy trì [D5]. Metasploit là bộ công cụ kiểm thử xâm nhập của Rapid7, trong đó mỗi module là một cách tấn công đã được đóng gói [D6]. Nếu một CVE đã có mã khai thác công khai thì kẻ tấn công dễ dùng hơn. Allodi và Massacci [6] cho thấy có PoC công khai là yếu tố rủi ro tốt hơn điểm CVSS cao.

**CPE (Common Platform Enumeration).** CPE là chuỗi mô tả một sản phẩm cụ thể, ví dụ `cpe:2.3:a:apache:tomcat:...`. NVD dùng CPE và khoảng phiên bản để nói CVE ảnh hưởng đến sản phẩm nào. Bài báo nền [1] đi theo chiều ngược lại: từ phần mềm quét được trên thiết bị, suy ra CPE, rồi tìm CVE.

**Bảng 2. Tóm tắt các tín hiệu dùng trong đề tài.**

| Tín hiệu | Ai công bố | Trả lời câu hỏi | Cập nhật | Vai trò trong đề tài |
|---|---|---|---|---|
| CVSS | CNA và NVD, theo đặc tả của FIRST | Lỗ hổng nặng cỡ nào về kỹ thuật | Khi CVE được phân tích hoặc sửa | Đặc trưng (tại mốc cắt) và baseline |
| EPSS | FIRST | Xác suất bị khai thác trong 30 ngày | Hằng ngày | Đặc trưng và baseline |
| CISA KEV | CISA | Đã có bằng chứng bị khai thác thật chưa | Khi có bằng chứng mới | Nhãn (vào KEV trong 90 ngày) |
| Exploit-DB | OffSec | Đã có mã khai thác công khai chưa | Khi có mã mới | Đặc trưng; nhãn của tập D5 |
| Metasploit | Rapid7 | Đã có module tấn công chưa | Khi có module mới | Đặc trưng |
| Lịch sử NVD | NIST | Ở ngày T, thông tin CVE là gì | Mỗi lần NVD sửa | Dựng lại dữ liệu đúng thời điểm |

### 1.3 Bài báo nền [1]

Bài báo nền của đề tài là nghiên cứu của Harry, Sivan-Sevilla và McDermott, đăng trên *Journal of Cybersecurity* năm 2025 [1].

![Trang đầu bài báo](../output/slide_figs/paper_tyae032_page1.png)

*Hình 2. Trang đầu của bài báo nền [1].*

**Vấn đề bài báo đặt ra.** Chính quyền các county ở Mỹ có rất nhiều thiết bị và dịch vụ kết nối Internet, nhưng chưa có nghiên cứu nào đo xem bề mặt tấn công đó lớn đến đâu và nguy hiểm cỡ nào trên quy mô cả nước.

**Cách làm.** Nhóm tác giả dùng nguồn mở (OSINT). Họ tìm domain và địa chỉ IP của các county, dùng Censys và Shodan để biết thiết bị đang chạy dịch vụ và phần mềm gì, đổi phần mềm có phiên bản thành CPE, rồi tra CVE tương ứng trên NVD. Mỗi CVE có điểm CVSS và EPSS. Rủi ro của một county được tính bằng trung bình CVSS nhân trung bình EPSS của các CVE tìm được.

**Kết quả chính.** Bài báo quét được 42.735 thiết bị của 3.095 county, chiếm khoảng 98% số county ở Mỹ. Tuy nhiên phần ghép được CVE chỉ phủ 1.003 county. Trên 1.003 county đó, điểm rủi ro có trung bình 0,586 và trung vị 0,0817 (Fig. 21 của bài báo). Tác giả cũng nhận thấy mật độ CVE cao không có nghĩa là dễ bị khai thác hơn.

**Hạn chế tác giả tự nêu.** Thiếu dữ liệu ở nhiều county; chỉ thấy được tài sản lộ ra ngoài; dịch vụ có thể đã được cấu hình an toàn hoặc đã vá ngầm (backport) nên kết quả chỉ là cận trên; dữ liệu chỉ chụp một lần; và việc ghép CPE sang CVE bị cản bởi Shodan thường ghi phiên bản là "Unknown", trong khi truy vấn NVD trực tiếp bị giới hạn số lần gọi.

**Điều đề tài kế thừa và điều đề tài làm khác.** Đề tài giữ ý tưởng kết hợp mức nghiêm trọng (CVSS) với khả năng bị khai thác (EPSS), và dùng đúng công thức CVSS × EPSS của bài báo làm một baseline ở cấp CVE. Điểm khác là đề tài không đo một county mà trả lời câu hỏi "CVE nào nên vá trước", và kiểm tra câu trả lời đó bằng nhãn khai thác thật (KEV) theo thời gian. Mục 6.10 so sánh chi tiết hai bên.

### 1.4 Bảng khảo sát (≥10 công trình đã bình duyệt, có DOI)

Mọi DOI dưới đây đã được tra trên Crossref (api.crossref.org) ngày 05/12/2026. Theo quy định của thầy, danh mục **không dùng bài chỉ đăng trên arXiv**.

**Bảng 1. Các công trình liên quan.** Cột "Kết quả chính" lấy từ tóm tắt (abstract) chính thức của từng bài, tra qua OpenAlex ngày 06/12/2026. Nên đối chiếu thêm với toàn văn.

| # | Công trình | Dữ liệu | Phương pháp | Kết quả chính (theo abstract) | Hạn chế đối với bài toán của DT137 |
|---|---|---|---|---|---|
| [1] | Harry và cs., J. Cybersecurity 2025 | 42.735 thiết bị Internet của 3.095 county (98% county Mỹ); NVD, EPSS | OSINT: dịch vụ → CPE → CVE; rủi ro = mean CVSS × mean EPSS | Lần đầu đo quy mô, độ đa dạng và mức dễ tổn thương của bề mặt tấn công county. Mật độ CVE không tương quan với khả năng bị khai thác | Đo mức độ, không kiểm chứng xếp hạng bằng nhãn khai thác về sau |
| [2] | Jacobs và cs., DTRAP 2021 (EPSS) | Khai thác thực tế + đặc trưng CVE công khai | Hồi quy logistic, khung mở | Xác suất bị khai thác trong 12 tháng đầu, ROC AUC = 0,838 | AUC không phản ánh hiệu quả ở ngân sách nhỏ; nhãn không công khai |
| [3] | Jacobs và cs., IEEE EuroS&PW 2023 (EPSS v3) | Dữ liệu từ nhóm SIG hơn 170 chuyên gia | Học máy (EPSS v3) | Cải thiện 82% so với mô hình trước trong việc phân biệt lỗ hổng bị khai thác | Mô hình đóng, không tái huấn luyện; mục tiêu là khai thác, không phải KEV |
| [4] | Jacobs và cs., J. Cybersecurity 2020 | Nhiều bộ dữ liệu, nhãn "exploit in the wild" | Học máy phân loại rủi ro cao/thấp, so sánh độ phủ và hiệu quả | Chiến lược dựa trên mô hình cân bằng độ phủ/hiệu quả tốt hơn heuristic | Dữ liệu khai thác không công khai |
| [5] | Bozorgi và cs., KDD 2010 | Báo cáo lỗ hổng công khai (văn bản, mốc thời gian, tham chiếu) | Bộ phân loại trên vector đặc trưng nhiều chiều | Dự đoán có bị khai thác và khi nào chính xác hơn nhiều so với heuristic chuẩn ngành | Nhãn "có exploit" khác "bị khai thác thực tế"; dữ liệu cũ |
| [6] | Allodi & Massacci, ACM TISSEC 2014 | Lỗ hổng, exploit PoC, exploit chợ đen, khai thác thực tế | Nghiên cứu case-control | Vá chỉ vì CVSS cao tương đương chọn ngẫu nhiên; có PoC là yếu tố rủi ro tốt hơn; exploit trên chợ đen giảm rủi ro nhiều nhất | Không xây mô hình xếp hạng; không điều chỉnh theo thời gian |
| [7] | Spring và cs., IEEE S&P 2021 | Phân tích đặc tả CVSS | Phê bình phương pháp | Công thức CVSS không được biện minh hình thức hay thực nghiệm; dùng CVSS làm điểm rủi ro là sai mục đích | Không có thực nghiệm định lượng |
| [8] | Chen và cs., KDD 2019 | Twitter + NVD | Đồ thị CVE–tác giả–tweet, Hawkes process, ensemble FEEU/FRET | 49% khai thác thực tế xảy ra trước khi có CVSS; F1 tăng 25,1%, MAE giảm 37,2% so với các cách điều chỉnh từ công trình trước | Phụ thuộc dữ liệu mạng xã hội |
| [9] | Wang & Xu, IEEE Access 2026 | 5 panel 04/2025–03/2026; EPSS hằng ngày; CVSS v3 do NVD chấm point-in-time; KEV dateAdded | Loại CVE đã ở KEV; nhãn vào KEV trong 90 ngày; XGBoost fusion; bootstrap ghép cặp 2.000 lần | Ở ngân sách 5%: EPSS bắt 47,37% và 58,33%, CVSS chỉ 15,79% và 8,33%; fusion không hơn EPSS ổn định. CVSS v3 do NVD chấm bị thiếu 21,3–30,2% | Chỉ dùng CVSS v3 do NVD chấm; ít panel; không có bằng chứng exploit |
| [10] | Kaufman và cs., ACM TKDD 2012 | Các cuộc thi data mining | Định nghĩa hình thức và cách phát hiện rò rỉ | Rò rỉ là một trong mười lỗi hàng đầu; tránh bằng tách learn/predict | Tổng quát, không riêng an ninh |

**Nhận xét theo từng nhóm công trình.**

*Nhóm đo bề mặt tấn công.* Bài báo nền [1] là đại diện. Điểm mạnh là quy mô rất lớn và dữ liệu thiết bị thật. Điểm yếu đối với bài toán vá lỗi là bài báo chỉ đo và mô tả, không có bước nào kiểm tra xem các CVE có điểm cao về sau có thật sự bị tấn công hay không.

*Nhóm dự đoán khai thác.* Bozorgi và cs. [5] là một trong những công trình đầu tiên dùng học máy để dự đoán lỗ hổng có bị khai thác không, dựa trên văn bản mô tả và thông tin công khai. Jacobs và cs. [4] so sánh các chiến lược vá theo hai tiêu chí: độ phủ (bắt được bao nhiêu lỗ hổng bị khai thác) và hiệu quả (bao nhiêu phần công sức vá là đúng chỗ), và cho thấy mô hình học tốt hơn các luật đơn giản. Từ hướng này ra đời EPSS [2], sau đó là EPSS v3 [3] với dữ liệu lớn hơn. Chen và cs. [8] dùng thêm Twitter và cho thấy nhiều lỗ hổng bị khai thác trước cả khi có điểm CVSS. Hạn chế chung của nhóm này là nhãn khai thác thường không công khai, nên người khác khó tái lập.

*Nhóm phê bình CVSS.* Allodi và Massacci [6] so sánh theo kiểu case-control và thấy vá chỉ vì CVSS cao cũng không tốt hơn chọn ngẫu nhiên bao nhiêu. Spring và cs. [7] phân tích chính đặc tả CVSS và kết luận công thức điểm chưa được biện minh, không nên dùng như điểm rủi ro. Hai công trình này giải thích vì sao đề tài không dùng CVSS một mình mà kết hợp với các tín hiệu khác.

*Nhóm đánh giá đúng thời điểm.* Wang và Xu [9] gần với đề tài nhất: họ dùng nhãn "vào KEV trong 90 ngày", lấy CVSS đúng tại thời điểm, đánh giá theo ngân sách 5% và dùng bootstrap ghép cặp. Kết luận của họ là mô hình kết hợp không hơn EPSS một cách ổn định. Đề tài dùng lại cách đặt bài toán này, nhưng mở rộng sang 20 mốc cắt, nhiều nguồn CVSS hơn và thêm bằng chứng exploit. Kaufman và cs. [10] cung cấp khung lý thuyết về rò rỉ dữ liệu: khi đặc trưng chứa thông tin mà lúc dự đoán thật chưa thể có. Đây chính là lỗi mà bài giữa kỳ mắc phải.

*Các phương pháp thống kê.* Phần đánh giá dùng gradient boosting [11], bootstrap [12], kiểm định McNemar [13] với hiệu chỉnh Holm [20], nDCG [14], PR-AUC [15], ECE [16], Brier [17], decision curve [18] và SHAP [19]. Mục 5 giải thích từng phương pháp.

### 1.5 Bộ dữ liệu công khai liên quan

Xem Bảng 3 (mục 4.1): NVD, NVD CVE Change History, EPSS, CISA KEV, Exploit-DB, Metasploit. Mọi đường dẫn được ghi trong danh mục tài liệu tham khảo.

Cả sáu nguồn đều là dữ liệu công khai, tải miễn phí, không cần tài khoản. Nhóm không dùng bộ dữ liệu tổng hợp sẵn trên Kaggle hay các trang chia sẻ dữ liệu, vì các bộ đó thường là một lần chụp, không cho biết thông tin nào có trước thời điểm nào. Bộ dữ liệu của bài báo nền [1] (kết quả quét Shodan và Censys theo county) không được công bố, nên không tải được.

### 1.6 Khoảng trống nghiên cứu

Khoảng trống được tổng hợp từ khảo sát và từ chính bài giữa kỳ của DT137:

- **G1. Rò rỉ thời gian (train/test "nhìn thấy nhau").** Nhiều đánh giá lấy CVSS hoặc đặc trưng từ snapshot tải *sau* thời điểm dự đoán [10]. Bài giữa kỳ dùng NVD tải ngày 24–25/09/2026 cho cutoff 17/06/2026, nên 11.331 bản ghi đã bị sửa sau cutoff (hạn chế H1).
- **G2. Một mốc cắt, ít nhãn.** Giữa kỳ chỉ có 1 cutoff và 24 nhãn dương (H2). Không đo được độ ổn định theo thời gian.
- **G3. Chọn trọng số và ngưỡng không có validation.** Trọng số 70:30 do người làm đặt tay (H4), không có quy trình đóng băng trước khi xem test.
- **G4. Thiếu kiểm định và bất định.** Phần lớn so sánh chỉ báo một con số, không có khoảng tin cậy, kiểm định ghép cặp hay hiệu chỉnh đa so sánh. Seed giữa kỳ chỉ phá hòa (H3).
- **G5. Hòa điểm ở đầu danh sách.** CVSS chỉ có khoảng 100 giá trị. Recall@K vì vậy phụ thuộc cách phá hòa, nhưng hiếm khi được báo cáo cận dưới và cận trên.
- **G6. Không có mô hình học và bằng chứng khai thác** (H5/H6). Không tái lập được Fig. 21 vì thiếu dữ liệu county (H7).

## 2. Mục tiêu nghiên cứu

1. **Xây dựng bộ dữ liệu** *DT137-PIT-2025-2026*: mỗi CVE ở mỗi mốc cắt hằng tháng chỉ mang thông tin *đã có trước mốc đó*. Bộ dữ liệu được dựng lại bằng cách phát lại lịch sử thay đổi của NVD (giải quyết G1, G2).
2. **Xây dựng mô hình** *PITRank*: gradient boosting trên đặc trưng CVSS, EPSS, bằng chứng khai thác và metadata, dự đoán khả năng CVE được thêm vào KEV trong 90 ngày (giải quyết G6).
3. **Đánh giá công bằng**: chia theo thời gian có khoảng cách ly (embargo); mọi lựa chọn chỉ dùng validation rồi đóng băng; ≥7 baseline chạy trên cùng dữ liệu; bootstrap phân tầng ghép cặp, McNemar + Holm, cận hòa điểm, hiệu chuẩn, decision curve, ablation, SHAP; chạy trên ≥3 tập dữ liệu (giải quyết G3–G5).

**Câu hỏi nghiên cứu.** Từ ba mục tiêu trên, nhóm đặt bốn câu hỏi cụ thể để trả lời bằng thực nghiệm:

- **RQ1.** Cách lấy dữ liệu sai thời điểm như ở giữa kỳ làm kết quả lệch bao nhiêu? (trả lời ở mục 4.2 và 6.9)
- **RQ2.** Mô hình học PITRank có bắt được nhiều CVE sắp vào KEV hơn các baseline CVSS, EPSS, CVSS × EPSS hay không, khi cùng ngân sách 5%? (mục 6.1)
- **RQ3.** Mô hình đã khóa tham số có còn tốt khi chạy trên các tập dữ liệu khác, như đổi thời gian, đổi nhãn hoặc đổi nhóm CVE? (mục 6.2)
- **RQ4.** Kết quả có ổn định theo mốc cắt và theo seed không, và đặc trưng nào đóng góp nhiều nhất? (mục 6.3 đến 6.6)

**Phạm vi.** Đề tài chỉ xếp hạng CVE ở mức toàn cục, giống góc nhìn của một đội vận hành chưa có thông tin tài sản riêng. Đề tài không quét hệ thống thật, không thử khai thác và không dùng dữ liệu riêng của tổ chức nào. Mọi bước chạy offline trên dữ liệu đã tải.

## 3. Kiến trúc mô hình PITRank

![Kiến trúc](../experiments/final_20261206T061148Z/figures/fig_architecture.png)

*Hình 3. Kiến trúc PITRank.*

- **Đầu vào tại mốc T:** trạng thái CVE được phát lại từ NVD CVE Change History đến trước T, EPSS ngày T (và tháng trước), Exploit-DB/Metasploit chỉ tính bằng chứng có trước T.
- **Bốn nhóm đặc trưng (17 đặc trưng):**
  - *CVSS*: điểm tại T, có/không có điểm, phiên bản 4.0, AV:N, AC:L, PR:N, UI:N, vector do NVD chấm.
  - *EPSS*: xác suất, percentile, Δ so với tháng trước.
  - *Exploit*: số exploit EDB trước T, số module MSF chắc chắn có trước T, tham chiếu NVD gắn nhãn "Exploit".
  - *Meta*: tuổi CVE (log), số tham chiếu (log), đã được NVD phân tích.
- **Bộ phân loại:** `HistGradientBoostingClassifier` [11], hàm mất mát log-loss (binary cross-entropy):
  L = −Σᵢ [yᵢ log pᵢ + (1−yᵢ) log(1−pᵢ)].
  Mỗi seed giữ mọi nhãn dương và lấy ngẫu nhiên 20% nhãn âm. Xác suất được hiệu chỉnh prior: odds' = odds × 0,2. Mô hình cuối là trung bình 10 seed.
- **Đầu ra:** xác suất P(vào KEV trong 90 ngày), dùng để xếp hạng theo ngân sách 1/5/10% hoặc top-K. SHAP [19] giải thích từng đặc trưng.

**Bảng 2b. Danh sách 17 đặc trưng** (tên cột lấy từ `results/frozen_params.json`).

| # | Đặc trưng | Nhóm | Ý nghĩa |
|---|---|---|---|
| 1 | cvss | CVSS | Điểm CVSS tại mốc T (0–10) |
| 2 | has_cvss | CVSS | CVE đã có điểm CVSS tại T hay chưa |
| 3 | cvss_v4 | CVSS | Vector được chọn là CVSS 4.0 |
| 4 | av_network | CVSS | Tấn công được qua mạng (AV:N) |
| 5 | ac_low | CVSS | Độ khó tấn công thấp (AC:L) |
| 6 | pr_none | CVSS | Không cần quyền trước (PR:N) |
| 7 | ui_none | CVSS | Không cần người dùng thao tác (UI:N) |
| 8 | cvss_nvd_source | CVSS | Vector được chọn do NVD chấm |
| 9 | epss | EPSS | Xác suất EPSS ngày T |
| 10 | epss_pct | EPSS | Percentile EPSS ngày T |
| 11 | epss_delta | EPSS | Thay đổi EPSS so với tháng trước |
| 12 | edb_before | Exploit | Số mã khai thác Exploit-DB có trước T |
| 13 | msf_before | Exploit | Số module Metasploit chắc chắn có trước T |
| 14 | exploit_ref | Exploit | NVD có tham chiếu gắn nhãn "Exploit" |
| 15 | age_days | Meta | Tuổi CVE tính đến T (ngày, dùng log) |
| 16 | n_refs | Meta | Số đường dẫn tham khảo (dùng log) |
| 17 | nvd_analyzed | Meta | NVD đã phân tích CVE hay chưa |

Mọi đặc trưng đều chỉ lấy thông tin có trước T. Ví dụ, số mã Exploit-DB chỉ đếm mã có ngày công bố trước T; tham chiếu và trạng thái phân tích lấy từ trạng thái phát lại của lịch sử NVD tại T chứ không lấy từ bản tải mới nhất.

**Vì sao chọn gradient boosting.** Dữ liệu có nhiều đặc trưng dạng có/không, phân phối EPSS rất lệch và quan hệ giữa các đặc trưng không tuyến tính (ví dụ CVSS cao chỉ đáng lo khi CVE còn mới). Gradient boosting trên cây quyết định [11] xử lý tốt kiểu dữ liệu này mà không cần chuẩn hóa. Nhóm vẫn giữ hồi quy logistic làm đối chứng, vì đây là mô hình đơn giản và chính EPSS bản đầu cũng dùng hồi quy logistic [2].

**Xử lý mất cân bằng nhãn.** Tỉ lệ dương ở train chỉ khoảng 86 trên 177.289 dòng. Nếu học trên toàn bộ, mô hình gần như chỉ thấy nhãn âm. Vì vậy mỗi seed giữ toàn bộ nhãn dương và lấy ngẫu nhiên 20% nhãn âm, sau đó chỉnh lại xác suất theo tỉ lệ lấy mẫu. Lặp lại với 10 seed rồi lấy trung bình giúp kết quả bớt phụ thuộc vào một lần lấy mẫu.

Nhóm đặc trưng SSVC của CISA-ADP được dựng nhưng **loại khỏi mô hình**. Lý do: SSVC chỉ xuất hiện trong lịch sử NVD từ đợt cập nhật hàng loạt ngày 17/06/2026, nên bằng 0 ở mọi mốc train và validation (ghi trong `config_final.json`).

## 4. Tập dữ liệu

### 4.1 Nguồn (dữ liệu thật, không sinh tổng hợp)

**Bảng 3. Nguồn dữ liệu và số bản ghi.**

| Nguồn | Link | File / phạm vi | Số bản ghi |
|---|---|---|---|
| NVD JSON 2.0 feeds | https://nvd.nist.gov/vuln/data-feeds | 2025 (timestamp 2026-09-25), 2026 (2026-09-24); 2023, 2024 (2026-12-04) | 45.311; 63.170; 31.520; 39.384 CVE |
| NVD CVE Change History API | https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`) | 241 trang, 01/01/2025–30/11/2026 | 1.186.999 sự kiện thay đổi |
| EPSS | https://www.first.org/epss/data<br>https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz | 23 snapshot đầu tháng 2025-01-01…2026-11-01 + 2026-06-17 | 7.201.274 dòng (23 file) + 341.232 |
| CISA KEV | https://github.com/cisagov/kev-data | kev-data, dateAdded mới nhất 2026-12-04 | 1.814 CVE |
| Exploit-DB | https://gitlab.com/exploit-database/exploitdb | files_exploits.csv | 47.182 exploit; 30.278 có mã CVE; 27.932 CVE |
| Metasploit | https://github.com/rapid7/metasploit-framework (db/modules_metadata_base.json) | modules_metadata_base.json | 7.285 module; 3.228 CVE có mod_time |
| Dữ liệu giữa kỳ | `experiments/final_run/candidates.csv` | cutoff 17/06/2026 | 68.032 ứng viên chưa ở KEV, 24 nhãn dương |

**Bảng 3b. Năm tập dữ liệu dùng để đánh giá (đều dựng từ các nguồn công khai ở Bảng 3, không sinh tổng hợp).**

| Tập | Lấy từ (link tải) | Thời gian / mốc cắt | Dòng | CVE | Dương (CVE) | Nhãn |
|---|---|---|---|---|---|---|
| D1 – DT137-PIT (tập chính, baseline) | NVD feeds + NVD History + EPSS + KEV (link ở Bảng 3) | test 2026-06-01…09-01 (4 mốc) | 358.813 | 105.822 | 92 (54) | vào KEV ≤ 90 ngày |
| D2 – DT137-PIT nhãn 180 ngày | như D1 | 2026-04-01…06-01 (3 mốc) | 207.899 | 75.880 | 64 (41) | vào KEV ≤ 180 ngày |
| D3 – Bộ dữ liệu giữa kỳ | NVD + EPSS 17/06/2026 (https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz) + KEV | cutoff 17/06/2026 | 68.032 | 68.032 | 24 | vào KEV sau 17/06/2026 |
| D4 – CVE cũ 2023–2024 | NVD feeds 2023, 2024 (https://nvd.nist.gov/vuln/data-feeds) + EPSS + KEV | 4 mốc test | 243.770 | 60.944 | 11 (7) | vào KEV ≤ 90 ngày |
| D5 – Nhãn Exploit-DB | NVD + EPSS + Exploit-DB (https://gitlab.com/exploit-database/exploitdb) | 2026-06-01…08-01 (3 mốc; Exploit-DB hết ở 11/11/2026) | 201.326 | 76.059 | 52 (39) | có exploit công khai đầu tiên ≤ 90 ngày |

Bảng sinh tự động: `experiments/cross_dataset_20261207T072426Z/cross_dataset_datasets.csv` (lệnh `python -X utf8 src/final/cross_dataset.py`).

Checksum SHA-256 của 273 file đầu vào nằm trong `run_manifest.json`. Danh mục tải và giấy phép nằm trong `data/extra/extra_manifest.csv`.

**Cách tải dữ liệu.** Toàn bộ dữ liệu được tải bằng script `tools/download_extra.py`, chạy bằng lệnh, không tải tay. Với mỗi file, script ghi lại đường dẫn nguồn, thời điểm tải, số dòng, số CVE khác nhau và mã SHA-256 vào `data/extra/extra_manifest.csv`. Nhờ vậy có thể chứng minh file trong máy đúng là file đã tải, và nếu file bị sửa thì lần chạy sau sẽ phát hiện.

**Chi tiết từng nguồn.**

- *NVD feed theo năm:* mỗi file là một JSON lớn chứa toàn bộ CVE của năm đó, kèm vector CVSS, cấu hình CPE và tham chiếu. Feed 2025 và 2026 là bản dùng từ giữa kỳ (timestamp 25/09/2026 và 24/09/2026); feed 2023 và 2024 (timestamp 04/12/2026) được tải thêm ngày 05/12/2026 để dựng tập D4.
- *NVD CVE Change History:* API trả về từng sự kiện thay đổi, mỗi trang tối đa 5.000 sự kiện. Nhóm tải theo 6 cửa sổ thời gian từ 01/01/2025 đến 30/11/2026, tổng 241 trang. Cửa sổ 22/04–18/08/2026 lớn nhất với 709.825 sự kiện, vì giai đoạn này có đợt cập nhật hàng loạt của NVD (ngày 17/06/2026, xem mục 3). Script kiểm tra số trang tải được bằng đúng số trang API báo, nên không có cửa sổ nào bị thiếu.
- *EPSS:* mỗi file là một bảng CSV nén gồm `cve`, `epss`, `percentile`, dòng đầu ghi phiên bản mô hình và ngày chấm điểm. Nhóm lấy bản ngày 01 mỗi tháng để khớp với các mốc cắt.
- *CISA KEV:* lấy từ kho GitHub chính thức của CISA, gồm cả bản CSV và JSON. Trường dùng chính là `cveID` và `dateAdded`.
- *Exploit-DB:* file `files_exploits.csv` có 47.182 dòng; cột `codes` chứa mã CVE nếu có, và có ngày công bố, ngày thêm vào kho.
- *Metasploit:* file `modules_metadata_base.json` mô tả 7.285 module, mỗi module có danh sách tham chiếu (trong đó có mã CVE) và thời điểm sửa cuối (`mod_time`).

### 4.2 Cách dựng (point-in-time)

- **Quần thể:** CVE có sự kiện "New CVE Received" từ 01/01/2025, tức toàn bộ vòng đời nằm trong lịch sử NVD (160.041 CVE đến 30/11/2026).
- **Mốc cắt T:** ngày 1 hằng tháng, từ 2025-02-01 đến 2026-09-01, tổng 20 mốc. Thêm 1 mốc 2026-06-18 00:00 để tái tạo bộ giữa kỳ.
- **CVSS tại T:** phát lại tuần tự các sự kiện có `created < T`. Quy tắc chọn: phiên bản cao nhất (4.0 > 3.1 > 3.0 > 2.0); trong cùng phiên bản ưu tiên vector của NVD. Điểm v2/v3.x tính bằng công thức chuẩn, có unit test theo giá trị đặc tả. Điểm v4.0 tra từ 6.602 cặp vector → điểm có trong các feed NVD (0 xung đột). Có 192 vector v4 không tra được, khi đó lùi về phiên bản thấp hơn.
- **Kiểm chứng phát lại:** với 108.481 CVE của snapshot 09/2026, trạng thái phát lại đến 30/11/2026 trùng điểm CVSS của snapshot ở 108.019 CVE (99,57%).
- **Nhãn:** CVE được thêm vào KEV trong [T, T+90 ngày). Nhãn độ nhạy 180 ngày chỉ dùng ở các mốc có đủ cửa sổ. CVE đã ở KEV trước T bị loại khỏi tập đánh giá.
- **Làm sạch:** loại CVE bị rejected tại T và CVE thiếu EPSS ngày T. Khóa (CVE, T) là duy nhất, nên không có bản ghi trùng.

**Các bước dựng dữ liệu, theo đúng thứ tự trong code (`src/final/pit_build.py`):**

1. Kiểm tra checksum của mọi file đầu vào. Nếu một file khác với manifest thì dừng.
2. Đọc 4 feed NVD để lập bảng tra điểm CVSS 4.0 (6.602 cặp vector và điểm, không có xung đột) và để có bản "snapshot" dùng cho so sánh.
3. Đọc lần lượt 241 file lịch sử theo thời gian. Mỗi sự kiện được áp vào trạng thái của CVE tương ứng: thêm hoặc xóa vector CVSS, đổi trạng thái phân tích, thêm tham chiếu. Có 647.978 sự kiện được áp dụng; 539.021 sự kiện thuộc CVE ngoài quần thể nên bỏ qua.
4. Mỗi khi thời gian phát lại vượt qua một mốc cắt T, chụp lại trạng thái của mọi CVE đã được nhận trước T. Đây chính là "những gì một người vận hành thấy được vào ngày T".
5. Ghép EPSS của ngày T, đếm bằng chứng Exploit-DB và Metasploit có trước T, và gán nhãn từ ngày `dateAdded` của KEV.
6. Ghi lại số lượng ở từng bước (Bảng 4) và các con số kiểm tra vào `dataset/data_audit.json`.

Cách làm này chậm hơn nhiều so với đọc thẳng một feed, nhưng là cách duy nhất để tránh dùng thông tin của tương lai.

**Bảng 4. Số lượng theo mốc cắt** (từ `dataset/cutoff_counts.csv`).

| Mốc T | Nhận trước T | Loại: rejected | Loại: thiếu EPSS | Đã ở KEV | **Ứng viên** | **Dương 90d** | Dương 180d | Có CVSS | CVSS ≠ snapshot |
|---|---|---|---|---|---|---|---|---|---|
| 2025-02-01 | 4.415 | 12 | 111 | 8 | 4.284 | 7 | 7 | 93,1% | 2.422 |
| 2025-03-01 | 8.246 | 27 | 240 | 21 | 7.958 | 6 | 7 | 84,2% | 3.795 |
| 2025-04-01 | 12.412 | 45 | 355 | 43 | 11.969 | 5 | 5 | 92,6% | 5.534 |
| 2025-05-01 | 16.554 | 86 | 451 | 55 | 15.962 | 8 | 11 | 95,1% | 6.186 |
| 2025-06-01 | 20.818 | 119 | 701 | 71 | 19.927 | 9 | 14 | 93,8% | 7.066 |
| 2025-07-01 | 24.617 | 149 | 800 | 83 | 23.585 | 8 | 18 | 93,2% | 7.478 |
| 2025-08-01 | 28.550 | 166 | 937 | 98 | 27.349 | 10 | 16 | 92,7% | 8.025 |
| 2025-09-01 | 32.287 | 174 | 1.036 | 106 | 30.971 | 15 | 21 | 92,9% | 8.310 |
| 2025-10-01 | 36.824 | 188 | 1.233 | 119 | 35.284 | 18 | 27 | 92,1% | 8.804 |
| 2025-11-01 | 41.213 | 211 | 1.321 | 138 | 39.543 | 10 | 23 | 92,7% | 9.176 |
| 2025-12-01 | 44.329 | 229 | 1.403 | 148 | 42.549 | 9 | 23 | 95,8% | 9.254 |
| 2026-01-01 | 49.972 | 262 | 1.525 | 165 | 48.020 | 21 | 29 | 95,7% | 10.124 |
| 2026-02-01 | 55.115 | 289 | 2.333 | 179 | 52.314 | 27 | 29 | 96,5% | 10.772 |
| 2026-03-01 | 59.923 | 306 | 2.512 | 199 | 56.906 | 27 | 31 | 96,9% | 11.452 |
| 2026-04-01 | 66.227 | 335 | 2.542 | 220 | 63.130 | 15 | 23 | 97,3% | 11.823 |
| 2026-05-01 | 72.112 | 358 | 2.593 | 242 | 68.919 | 6 | 15 | 97,7% | 11.313 |
| 2026-06-01 | 79.097 | 367 | 2.622 | 258 | 75.850 | 15 | 26 | 97,6% | 11.882 |
| 2026-06-18 (giữa kỳ) | 83.851 | 393 | 2.966 | 271 | 80.221 | 21 | – | 97,9% | 11.839 |
| 2026-07-01 | 87.098 | 403 | 2.666 | 279 | 83.750 | 25 | – | 97,5% | 12.210 |
| 2026-08-01 | 97.017 | 462 | 2.767 | 303 | 93.485 | 26 | – | 98,3% | 11.617 |
| 2026-09-01 | 109.736 | 508 | 3.172 | 328 | 105.728 | 26 | – | 98,0% | 11.854 |

Cột "CVSS ≠ snapshot" gồm cả CVE không có trong feed 2025/2026 (ví dụ mã CVE-2024 được NVD nhận năm 2025). Nếu chỉ xét CVE có trong snapshot, tỉ lệ CVSS tại T khác snapshot giảm từ 11,5% (2025-02) xuống 0,5% (2026-09). **Riêng các nhãn dương có trong snapshot, 17,6% (47/267) có CVSS tại cutoff khác snapshot.** Đây là lượng rò rỉ mà cách làm giữa kỳ bỏ qua.

![Dataset](../experiments/final_20261206T061148Z/figures/fig_dataset_cutoffs.png)

*Hình 4. Ứng viên và nhãn dương theo mốc cắt, kèm vùng train/validation/test.*

![Leakage](../experiments/final_20261206T061148Z/figures/fig_cvss_leakage.png)

*Hình 5. Tỉ lệ CVE có CVSS tại cutoff khác snapshot 09/2026.*

![EDA](../experiments/final_20261206T061148Z/figures/fig_eda_distributions.png)

*Hình 6. Phân bố CVSS, log EPSS và tuổi CVE theo nhãn.*

### 4.3 Chia tập theo thời gian có embargo

**Bảng 5. Chia tập.**

| Tập | Mốc cắt | Dòng (CVE×T) | Nhãn dương | CVE khác nhau | CVE dương khác nhau |
|---|---|---|---|---|---|
| Train | 2025-02 … 2025-10 (9) | 177.289 | 86 | 35.410 | 52 |
| Validation | 2026-01 … 2026-03 (3) | 157.240 | 75 | 56.939 | 41 |
| Test | 2026-06 … 2026-09 (4) | 358.813 | 92 | 105.822 | 54 |

Các tháng 2025-11/12 và 2026-04/05 không dùng (embargo). Mục đích là để cửa sổ nhãn 90 ngày của tập trước không chồng lên mốc đầu của tập sau. Ràng buộc này được kiểm bằng unit test `test_split_embargo`.

## 5. Huấn luyện và phương pháp đánh giá

**Giao thức đóng băng:**

1. Mô hình học chỉ fit trên train.
2. Trên validation, chọn: trọng số CVSS+EPSS (lưới bước 0,05), trọng số CVSS+EPSS+Exploit, C của LR, (learning_rate, max_depth) của GBM. Tiêu chí: Recall@5% trung bình, hòa thì xét AP. Ngưỡng τ* là điểm số tại biên ngân sách 5%, lấy trung bình trên các mốc validation.
3. Ghi `frozen_params.json`, sau đó mới tính test, và chỉ tính một lần.

**Tham số đã đóng băng:** CVSS+EPSS chọn w_CVSS = 0, tức trùng với EPSS percentile. CVSS+EPSS+Exploit chọn 0,1/0,8/0,1. LR chọn C = 0,01. GBM chọn learning_rate 0,05, max_depth 3, 200 vòng.

**Chính sách so sánh (≥7 baseline, cùng dữ liệu, cùng giao thức):**

1. CVSS
2. EPSS
3. CVSS+EPSS có trọng số
4. CVSS×EPSS (công thức của bài báo nền, ở cấp CVE)
5. Luật tầng: KEV → EPSS ≥ 0,088 → CVSS ≥ 7. Luật này do nhóm hiện thực; ý tưởng lấy từ một preprint không đưa vào tài liệu tham khảo theo quy định
6. CVSS+EPSS+Exploit
7. Hồi quy logistic
8. PITRank-GBM (đề xuất)

Thêm 2 tham chiếu *rò rỉ* để đo tác động của G1: CVSS lấy từ snapshot, và công thức giữa kỳ 70:30 với CVSS snapshot.

**Chỉ số:**

- Recall và precision ở ngân sách 1/5/10% số ứng viên và ở top-K (10/25/50/100); AP (PR-AUC) [15]; nDCG@K [14]; workload đạt 50% recall.
- Lấy trung bình macro trên 4 mốc test.
- **Bất định:** bootstrap phân tầng ghép cặp, 2.000 lần lặp [12]. Trong mỗi mốc, tập dương và tập âm được lấy lại riêng; mọi chính sách dùng chung một bộ mẫu lấy lại.
- **Kiểm định:** McNemar chính xác [13] trên hit/miss của 92 cặp (mốc, CVE dương) ở ngân sách 5%, hiệu chỉnh Holm [20].
- **Hòa điểm:** cận dưới và cận trên của recall, ứng với việc đặt nhãn dương cuối hoặc đầu mỗi khối hòa.
- **Hiệu chuẩn:** ECE (chia bin đều và chia bin cùng tần suất) [16], Brier [17], đồ thị tin cậy. Thêm decision curve [18].

**Định nghĩa các chỉ số.** Gọi N là số ứng viên tại một mốc cắt, P là số nhãn dương, và danh sách đã được xếp theo điểm giảm dần.

- *Recall theo ngân sách b:* chọn k = ⌈b × N⌉ CVE đầu danh sách. Recall@b = (số nhãn dương nằm trong k CVE đó) / P. Ví dụ Recall@5% = 0,5 nghĩa là nếu chỉ vá 5% danh sách thì bắt được một nửa số CVE sẽ vào KEV.
- *Precision theo ngân sách:* Precision@b = (số nhãn dương trong k CVE) / k. Vì nhãn dương quá hiếm nên precision luôn rất nhỏ; nhóm báo cáo để đầy đủ nhưng không dùng để so sánh chính.
- *AP (Average Precision, PR-AUC) [15]:* trung bình precision tại mọi vị trí có nhãn dương. AP đo chất lượng của toàn bộ danh sách, không riêng một ngân sách.
- *nDCG@K [14]:* đo xem các nhãn dương có nằm sát đầu danh sách hay không; nhãn dương ở vị trí i được tính trọng số 1/log₂(i+1), rồi chia cho giá trị tốt nhất có thể.
- *Workload50:* số CVE phải xem từ đầu danh sách để bắt được 50% nhãn dương. Chỉ số này càng nhỏ càng tốt.
- *Bootstrap phân tầng ghép cặp [12]:* lấy lại mẫu 2.000 lần, mỗi lần lấy lại riêng tập dương và tập âm trong từng mốc, rồi tính chỉ số cho mọi chính sách trên cùng một mẫu. KTC 95% là phân vị 2,5% và 97,5% của 2.000 giá trị. Vì các chính sách dùng chung mẫu nên có thể tính khoảng tin cậy cho chênh lệch giữa hai chính sách.
- *McNemar chính xác [13]:* với mỗi cặp (mốc, CVE dương), ghi lại hai chính sách bắt được hay không. Chỉ những cặp mà một bên bắt còn bên kia sót mới mang thông tin. Kiểm định xem số cặp "chỉ GBM bắt" và "chỉ đối thủ bắt" có lệch nhau hơn mức ngẫu nhiên không.
- *Hiệu chỉnh Holm [20]:* khi làm nhiều phép so sánh cùng lúc, khả năng có một kết quả "có ý nghĩa" do may mắn tăng lên. Holm sắp các p-value tăng dần và nhân với số phép so sánh còn lại, nên kết luận chặt hơn.
- *ECE [16]:* chia dự đoán thành các nhóm theo xác suất, so sánh xác suất trung bình với tỉ lệ dương thật trong từng nhóm, rồi lấy trung bình có trọng số độ lệch.
- *Brier [17]:* trung bình bình phương (p − y). Brier của mô hình nên nhỏ hơn Brier khi luôn đoán bằng tỉ lệ dương.
- *Decision curve [18]:* với ngưỡng t, net benefit = TP/N − FP/N × t/(1−t). Chỉ số này cho biết dùng mô hình có lợi hơn "vá tất cả" hay "không vá gì" ở từng mức chấp nhận báo nhầm.

**Vì sao không dùng accuracy hay ROC AUC làm chỉ số chính.** Với tỉ lệ dương 0,026%, một mô hình đoán "không ai vào KEV" đã có accuracy 99,97%. ROC AUC cũng dễ cho số đẹp vì có quá nhiều nhãn âm dễ phân biệt. Người vận hành chỉ quan tâm phần đầu danh sách, nên recall theo ngân sách và workload phản ánh đúng nhu cầu hơn.

**Bảng 5b. Kết quả chọn tham số trên validation** (trung bình 3 mốc 2026-01…03, từ `results/tuning_validation.csv`).

| Mô hình | Tham số | Recall@5% (validation) | AP (validation) |
|---|---|---|---|
| GBM | learning_rate 0,05; max_depth 3 | **0,410** | 0,023 |
| GBM | learning_rate 0,05; max_depth 6 | 0,393 | 0,018 |
| GBM | learning_rate 0,10; max_depth 3 | 0,385 | 0,019 |
| GBM | learning_rate 0,10; max_depth 6 | 0,376 | 0,010 |
| LR | C = 0,01 | **0,385** | 0,007 |
| LR | C = 0,1 | 0,352 | 0,012 |
| LR | C = 1 | 0,364 | 0,015 |
| LR | C = 10 | 0,365 | 0,014 |
| CVSS+EPSS | w_CVSS = 0 | **0,418** | 0,015 |
| CVSS+EPSS | w_CVSS = 0,4 | 0,390 | 0,021 |
| CVSS+EPSS | w_CVSS = 0,8 | 0,402 | 0,020 |
| CVSS+EPSS | w_CVSS = 1 (chỉ CVSS) | 0,256 | 0,003 |

Tham số được chọn theo Recall@5% cao nhất trên validation. Có thể thấy trên validation, chỉ dùng CVSS cho kết quả kém nhất (0,256), nên lưới chọn trọng số CVSS bằng 0. Kết quả trên test (mục 6.1) lại cho thấy CVSS tốt hơn EPSS. Đây là một ví dụ cho thấy thứ hạng giữa các cách chấm điểm thay đổi theo thời gian.

## 6. Thực nghiệm

Môi trường: CPython 3.14.5, numpy 2.5.3, pandas 3.0.6, scikit-learn 1.9.1, shap 0.54.1, Windows 11, Intel 12 luồng. Một lần chạy toàn bộ mất 402 giây; bộ nhớ đỉnh khoảng 2,6 GB (đo ở lần chạy trước). Lệnh chạy: `python -X utf8 src/final/run_final.py`.

### 6.1 Baseline trên tập của nhóm (D1: test, nhãn 90 ngày)

**Bảng 6. Kết quả trên tập test** (trung bình 4 mốc; [KTC 95% bootstrap]).

| Chính sách | Recall@1% | **Recall@5%** | Recall@10% | AP | nDCG@100 | Workload50 (% ứng viên) |
|---|---|---|---|---|---|---|
| **PITRank-GBM** | 0,305 [0,219; 0,403] | **0,508 [0,406; 0,607]** | 0,662 [0,563; 0,757] | 0,012 [0,006; 0,032] | 0,070 | 6,9% |
| Hồi quy logistic | 0,287 [0,200; 0,376] | 0,479 [0,383; 0,580] | 0,629 [0,531; 0,730] | 0,020 [0,007; 0,045] | 0,092 | 5,9% |
| CVSS | 0,204 [0,123; 0,288] | 0,408 [0,309; 0,512] | 0,574 [0,475; 0,674] | 0,007 [0,003; 0,016] | 0,045 | 7,4% |
| CVSS×EPSS | 0,219 [0,137; 0,305] | 0,362 [0,270; 0,466] | 0,457 [0,363; 0,559] | 0,006 [0,003; 0,015] | 0,034 | 19,5% |
| Luật tầng EPSS/CVSS | 0,186 [0,117; 0,264] | 0,351 [0,259; 0,450] | 0,433 [0,331; 0,536] | 0,003 [0,002; 0,005] | 0,015 | 14,5% |
| CVSS+EPSS+Exploit | 0,173 [0,102; 0,252] | 0,333 [0,245; 0,429] | 0,398 [0,298; 0,495] | 0,003 [0,001; 0,013] | 0,011 | 25,9% |
| EPSS | 0,209 [0,132; 0,295] | 0,323 [0,232; 0,424] | 0,437 [0,342; 0,539] | 0,004 [0,002; 0,010] | 0,022 | 24,6% |
| CVSS+EPSS (w=0) | 0,209 [0,132; 0,295] | 0,323 [0,232; 0,424] | 0,437 [0,343; 0,539] | 0,004 [0,002; 0,010] | 0,022 | 24,6% |
| *CVSS snapshot (rò rỉ)* | 0,194 | 0,464 [0,358; 0,561] | 0,639 | 0,008 | 0,047 | 6,6% |
| *Giữa kỳ 70:30 (rò rỉ)* | 0,199 | 0,421 [0,326; 0,516] | 0,556 | 0,014 | 0,074 | 6,8% |

Tỉ lệ dương chỉ 0,026%. Precision@5% của mọi chính sách vì vậy nằm trong khoảng 0,002–0,003, và AP tuyệt đối thấp. Nên đọc recall theo ngân sách.

![Test](../experiments/final_20261206T061148Z/figures/fig_test_results.png)

*Hình 7. Recall@5% và AP trên test, kèm KTC 95%.*

**Bảng 7. McNemar chính xác + Holm** (tập test D1, ngân sách 5%, 92 cặp dương; PITRank-GBM bắt được 47 cặp; Holm tính chung cho 9 phép so sánh; từ `experiments/final_20261206T061148Z/results/mcnemar_holm.csv`).

| So với | Hit của đối thủ | Chỉ GBM bắt | Chỉ đối thủ bắt | p | p (Holm) | Khác biệt Recall@5% [KTC bootstrap] |
|---|---|---|---|---|---|---|
| EPSS | 31 | 22 | 6 | 0,0037 | **0,033** | +0,183 [0,069; 0,296] |
| CVSS+EPSS (w=0) | 31 | 22 | 6 | 0,0037 | **0,033** | +0,183 [0,069; 0,296] |
| CVSS+EPSS+Exploit | 32 | 21 | 6 | 0,0059 | **0,041** | +0,173 [0,061; 0,280] |
| Luật tầng | 33 | 22 | 8 | 0,016 | 0,097 | +0,154 [0,036; 0,276] |
| CVSS×EPSS | 35 | 19 | 7 | 0,029 | 0,145 | +0,144 [0,032; 0,251] |
| CVSS | 36 | 18 | 7 | 0,043 | 0,173 | +0,098 [−0,009; 0,202] |
| Hồi quy logistic | 44 | 9 | 6 | 0,61 | 0,86 | +0,027 [−0,065; 0,115] |
| CVSS snapshot (rò rỉ) | 41 | 16 | 10 | 0,33 | 0,86 | +0,047 [−0,059; 0,152] |
| Giữa kỳ 70:30 (rò rỉ) | 41 | 14 | 8 | 0,29 | 0,86 | +0,087 [−0,009; 0,188] |

**Kết luận thống kê:**

- PITRank-GBM tốt hơn EPSS (Holm p = 0,033), CVSS+EPSS (Holm p = 0,033) và CVSS+EPSS+Exploit (Holm p = 0,041), có ý nghĩa sau hiệu chỉnh Holm.
- So với luật tầng (Holm p = 0,097), CVSS×EPSS của bài báo (Holm p = 0,145) và CVSS (Holm p = 0,173): hướng chênh lệch nghiêng về GBM, nhưng chưa có ý nghĩa sau Holm.
- **Không có bằng chứng GBM hơn hồi quy logistic.** LR có AP, nDCG@100, workload và hiệu chuẩn tốt hơn.

**Hòa điểm (Bảng 8, trung bình 4 mốc test).**

| Chính sách | Recall@5% (min–max theo cách phá hòa) | Kích thước khối hòa tại biên 5% |
|---|---|---|
| CVSS | 0,204 – 0,434 | 3.794 CVE |
| CVSS snapshot | 0,408 – 0,464 | 1.293 |
| Luật tầng | 0,199 – 0,867 | 40.299 |
| PITRank-GBM / LR / EPSS | không đổi (khối hòa ≤ 10) | 1–10 |

Recall@5% = 0,408 của CVSS phụ thuộc hoàn toàn vào phá hòa ngẫu nhiên; khoảng thực là 0,20–0,43. Luật tầng còn bất định hơn. Mô hình xác suất không gặp vấn đề này.

**Điểm vận hành τ\* (đóng băng từ validation, Bảng 9).** Ở τ*, PITRank-GBM đánh dấu 11,8% ứng viên test (mục tiêu là 5%), recall 0,663, precision 0,0014. Ma trận nhầm lẫn: TP = 61, FN = 31, FP = 42.281, TN = 316.440. LR giữ gần đúng ngân sách hơn: 5,6%, recall 0,511, TP = 47. Phân phối điểm của GBM lệch giữa validation và test, nên τ* cố định không giữ được ngân sách. Đây là phát hiện cần lưu ý khi triển khai.

![CM](../experiments/final_20261206T061148Z/figures/fig_confusion_tau.png)

*Hình 8. Ma trận nhầm lẫn tại τ\*.*

**Bảng 9b. Điểm vận hành τ\* của mọi chính sách trên test** (từ `results/operating_point_tau.csv`; τ\* chọn trên validation ở ngân sách 5%).

| Chính sách | Tỉ lệ bị đánh dấu | TP | FN | FP | Recall | Precision |
|---|---|---|---|---|---|---|
| PITRank-GBM | 11,8% | 61 | 31 | 42.281 | 0,663 | 0,0014 |
| Hồi quy logistic | 5,6% | 47 | 45 | 19.924 | 0,511 | 0,0024 |
| CVSS | 5,3% | 38 | 54 | 19.127 | 0,413 | 0,0020 |
| EPSS | 10,8% | 43 | 49 | 38.880 | 0,467 | 0,0011 |
| CVSS×EPSS | 11,1% | 45 | 47 | 39.900 | 0,489 | 0,0011 |
| Luật tầng | 45,8% | 79 | 13 | 164.371 | 0,859 | 0,0005 |
| CVSS+EPSS+Exploit | 4,5% | 29 | 63 | 16.241 | 0,315 | 0,0018 |
| *CVSS snapshot (rò rỉ)* | 7,1% | 49 | 43 | 25.292 | 0,533 | 0,0019 |
| *Giữa kỳ 70:30 (rò rỉ)* | 6,6% | 42 | 50 | 23.464 | 0,457 | 0,0018 |

Khi dùng ngưỡng cố định thay vì đúng 5%, các chính sách đánh dấu số lượng khác nhau nên không so được trực tiếp. Luật tầng có recall cao nhất nhưng đánh dấu gần một nửa số CVE, tức gần như không chọn lọc gì. Bảng này chủ yếu để thấy rằng ngưỡng chọn trên validation không giữ đúng ngân sách khi sang test.

**Bảng 9c. Recall@5% theo từng mốc test** (từ `results/test_metrics_per_cutoff.csv`).

| Chính sách | 2026-06-01 (15 dương) | 2026-07-01 (25) | 2026-08-01 (26) | 2026-09-01 (26) |
|---|---|---|---|---|
| PITRank-GBM | 0,467 | **0,720** | **0,462** | **0,385** |
| Hồi quy logistic | 0,467 | **0,720** | **0,462** | 0,269 |
| CVSS | **0,533** | 0,520 | 0,346 | 0,231 |
| EPSS | 0,200 | 0,400 | 0,423 | 0,269 |
| CVSS×EPSS | 0,200 | 0,440 | **0,462** | 0,346 |
| Luật tầng | 0,267 | 0,560 | 0,346 | 0,231 |
| CVSS+EPSS+Exploit | 0,200 | 0,400 | 0,423 | 0,308 |
| *CVSS snapshot (rò rỉ)* | 0,600 | 0,640 | 0,385 | 0,231 |
| *Giữa kỳ 70:30 (rò rỉ)* | 0,200 | 0,600 | 0,538 | 0,346 |

GBM đứng đầu hoặc đồng hạng đầu ở 3/4 mốc. Mốc 2026-06-01 có ít nhãn dương nhất (15), và ở mốc này CVSS tốt hơn. Số ứng viên tăng dần từ 75.850 lên 105.728 qua 4 mốc, nên 5% ở các mốc sau là nhiều CVE hơn.

**Bảng 9d. Chênh lệch giữa GBM và từng đối thủ, bootstrap 2.000 lần** (từ `results/bootstrap_differences.csv`; giá trị dương nghĩa là GBM tốt hơn, riêng workload thì âm là tốt hơn).

| GBM trừ | ΔRecall@5% [KTC 95%] | ΔRecall@10% [KTC 95%] | ΔAP [KTC 95%] | ΔWorkload50 [KTC 95%] |
|---|---|---|---|---|
| CVSS | +0,098 [−0,009; 0,202] | +0,087 [−0,027; 0,196] | +0,007 [−0,006; 0,025] | −0,017 [−0,067; 0,022] |
| EPSS | +0,183 [0,069; 0,296] | +0,223 [0,110; 0,335] | +0,010 [0,001; 0,027] | −0,177 [−0,261; −0,072] |
| CVSS×EPSS | +0,144 [0,032; 0,251] | +0,204 [0,089; 0,313] | +0,009 [−0,002; 0,025] | −0,131 [−0,208; −0,043] |
| Luật tầng | +0,154 [0,036; 0,276] | +0,228 [0,106; 0,346] | +0,012 [0,003; 0,029] | −0,088 [−0,159; −0,023] |
| CVSS+EPSS+Exploit | +0,173 [0,061; 0,280] | +0,268 [0,156; 0,375] | +0,011 [−0,000; 0,028] | −0,184 [−0,266; −0,085] |
| Hồi quy logistic | +0,027 [−0,065; 0,115] | +0,031 [−0,061; 0,128] | −0,006 [−0,031; 0,015] | −0,002 [−0,043; 0,032] |
| *CVSS snapshot (rò rỉ)* | +0,047 [−0,059; 0,152] | +0,020 [−0,085; 0,131] | +0,006 [−0,008; 0,024] | −0,007 [−0,046; 0,029] |
| *Giữa kỳ 70:30 (rò rỉ)* | +0,087 [−0,008; 0,188] | +0,107 [0,004; 0,207] | −0,002 [−0,022; 0,018] | −0,013 [−0,051; 0,021] |

Khoảng tin cậy không chứa 0 với EPSS, CVSS×EPSS, luật tầng và CVSS+EPSS+Exploit ở cả Recall@5% lẫn Recall@10%. Với CVSS và hồi quy logistic, khoảng tin cậy chứa 0, khớp với kết luận của McNemar ở Bảng 7.

### 6.2 Chạy trên các tập dữ liệu khác

**Bảng 10. Recall@5% / AP trên D1–D5 (mô hình đã khóa tham số, không chỉnh lại theo từng tập).**

| Tập | Dòng | Dương | GBM | LR | CVSS | EPSS | CVSS×EPSS | CVSS snapshot (rò rỉ) |
|---|---|---|---|---|---|---|---|---|
| D1. PIT test, nhãn 90 ngày | 358.813 | 92 | **0,508** / 0,012 | 0,479 / 0,020 | 0,408 / 0,007 | 0,323 / 0,004 | 0,362 / 0,006 | 0,464 / 0,008 |
| D2. PIT 2026-04…06, nhãn 180 ngày | 207.899 | 64 | 0,342 / 0,039 | 0,283 / 0,004 | 0,390 / 0,003 | 0,262 / 0,001 | 0,262 / 0,001 | 0,499 / 0,003 |
| D3. Bộ giữa kỳ (cutoff 17/06/2026, đặc trưng PIT) | 68.032 | 24 | 0,667 / 0,029 | **0,708** / 0,019 | 0,417 / 0,005 | 0,417 / 0,006 | 0,417 / 0,008 | 0,458 / 0,005 |
| D4. CVE cũ 2023–2024 tại mốc test (CVSS snapshot) | 243.770 | 11 | 0,333 / 0,001 | 0,292 / 0,001 | 0,000 / 0,000 | **0,417** / 0,001 | 0,417 / 0,001 | – |
| D5. Nhãn khác: exploit Exploit-DB ≤ 90 ngày (2026-06…08) | 201.326 | 52 | 0,317 / **0,025** | **0,439** / 0,009 | 0,229 / 0,001 | 0,247 / 0,002 | 0,321 / 0,002 | – |

- **D3 (dữ liệu giữa kỳ):** mô hình học bắt được 16–17/24 CVE trong top 5%. Công thức giữa kỳ 70:30 bắt 14/24 (0,583).
- **D2 (nhãn 180 ngày):** ưu thế của GBM không giữ ở Recall@5%; CVSS đạt 0,390 so với 0,342. GBM vẫn có AP cao nhất (0,039).
- **D4 (CVE cũ):** mô hình học trên CVE mới không tổng quát sang CVE cũ. Ở đây chỉ dùng 12 đặc trưng di động, và chỉ có 11 nhãn dương. EPSS tốt nhất. Trên D1, cùng bộ 12 đặc trưng cho GBM 0,365 và LR 0,362. Như vậy nhóm *meta* (tuổi, số tham chiếu, đã phân tích) đóng góp lớn trên D1, nhưng không có ở D4.

- **D5 (nguồn nhãn khác – Exploit-DB):** chỉ xét CVE chưa có bằng chứng exploit tại mốc T. LR tốt nhất ở Recall@5% (0,439), GBM 0,317 nhưng có AP cao nhất (0,025). Như vậy mô hình học vẫn hơn CVSS (0,229) và EPSS (0,247) khi đổi sang định nghĩa "bị khai thác" khác KEV.
**Bảng 10b. Kết quả đầy đủ của 7 mô hình trên 5 tập** (Recall@1% / Recall@5% [KTC 95%] / Recall@10% / AP; từ `experiments/cross_dataset_20261207T072426Z/cross_dataset_metrics.csv`).

| Tập | Mô hình | Recall@1% | Recall@5% [KTC 95%] | Recall@10% | AP |
|---|---|---|---|---|---|
| D1 | CVSS | 0,204 | 0,408 [0,309; 0,512] | 0,574 | 0,007 |
| D1 | EPSS | 0,209 | 0,323 [0,232; 0,424] | 0,437 | 0,004 |
| D1 | CVSS×EPSS | 0,219 | 0,362 [0,270; 0,466] | 0,457 | 0,006 |
| D1 | Luật tầng | 0,186 | 0,351 [0,259; 0,450] | 0,433 | 0,003 |
| D1 | CVSS+EPSS+Exploit | 0,173 | 0,333 [0,245; 0,429] | 0,398 | 0,003 |
| D1 | Hồi quy logistic | 0,287 | 0,479 [0,383; 0,580] | 0,629 | 0,020 |
| D1 | **PITRank-GBM** | **0,305** | **0,508 [0,406; 0,607]** | **0,662** | 0,012 |
| D2 | CVSS | 0,167 | **0,390 [0,268; 0,514]** | **0,539** | 0,003 |
| D2 | EPSS | 0,171 | 0,262 [0,154; 0,372] | 0,275 | 0,001 |
| D2 | CVSS×EPSS | 0,171 | 0,262 [0,154; 0,372] | 0,289 | 0,001 |
| D2 | Luật tầng | 0,086 | 0,270 [0,161; 0,381] | 0,310 | 0,001 |
| D2 | CVSS+EPSS+Exploit | 0,064 | 0,248 [0,143; 0,358] | 0,275 | 0,001 |
| D2 | Hồi quy logistic | 0,155 | 0,283 [0,176; 0,392] | 0,387 | 0,004 |
| D2 | **PITRank-GBM** | **0,301** | 0,342 [0,224; 0,459] | 0,465 | **0,039** |
| D3 | CVSS | 0,208 | 0,417 [0,250; 0,667] | 0,708 | 0,005 |
| D3 | EPSS | 0,208 | 0,417 [0,208; 0,625] | 0,542 | 0,006 |
| D3 | CVSS×EPSS | 0,208 | 0,417 [0,208; 0,625] | 0,667 | 0,008 |
| D3 | Luật tầng | 0,250 | 0,333 [0,167; 0,501] | 0,375 | 0,004 |
| D3 | CVSS+EPSS+Exploit | 0,208 | 0,458 [0,250; 0,667] | 0,500 | 0,003 |
| D3 | Hồi quy logistic | 0,375 | **0,708 [0,500; 0,875]** | **0,833** | 0,019 |
| D3 | **PITRank-GBM** | **0,417** | 0,667 [0,458; 0,833] | 0,792 | **0,029** |
| D4 | CVSS | 0,000 | 0,000 [0,000; 0,000] | 0,333 | 0,000 |
| D4 | EPSS | **0,167** | **0,417 [0,125; 0,667]** | **0,604** | 0,001 |
| D4 | CVSS×EPSS | **0,167** | **0,417 [0,125; 0,667]** | 0,417 | 0,001 |
| D4 | Luật tầng | 0,000 | **0,417 [0,125; 0,667]** | 0,417 | 0,000 |
| D4 | CVSS+EPSS+Exploit | 0,083 | **0,417 [0,125; 0,667]** | **0,604** | 0,001 |
| D4 | Hồi quy logistic | **0,167** | 0,292 [0,083; 0,500] | 0,292 | 0,001 |
| D4 | **PITRank-GBM** | 0,125 | 0,333 [0,083; 0,583] | 0,333 | 0,001 |
| D5 | CVSS | 0,092 | 0,229 [0,105; 0,383] | 0,424 | 0,001 |
| D5 | EPSS | 0,125 | 0,247 [0,117; 0,386] | 0,350 | 0,002 |
| D5 | CVSS×EPSS | 0,125 | 0,321 [0,179; 0,465] | 0,365 | 0,002 |
| D5 | Luật tầng | 0,062 | 0,168 [0,058; 0,297] | 0,261 | 0,005 |
| D5 | CVSS+EPSS+Exploit | 0,125 | 0,292 [0,151; 0,435] | 0,350 | 0,002 |
| D5 | Hồi quy logistic | **0,169** | **0,439 [0,285; 0,596]** | **0,564** | 0,009 |
| D5 | **PITRank-GBM** | 0,106 | 0,317 [0,179; 0,468] | 0,517 | **0,025** |

![Cross dataset](../experiments/cross_dataset_20261207T072426Z/fig_cross_dataset.png)

*Hình 9. Recall@5% của các mô hình trên 5 tập dữ liệu.*

**Bảng 10c. McNemar trên từng tập (GBM so với đối thủ, ngân sách 5%, Holm trong từng tập với 6 phép so sánh;** từ `cross_dataset_mcnemar.csv`).

| Tập | So với | Chỉ GBM bắt | Chỉ đối thủ bắt | p | p (Holm) |
|---|---|---|---|---|---|
| D1 | EPSS | 22 | 6 | 0,0037 | **0,022** |
| D1 | CVSS+EPSS+Exploit | 21 | 6 | 0,0059 | **0,030** |
| D1 | CVSS | 18 | 7 | 0,043 | 0,087 |
| D1 | Hồi quy logistic | 9 | 6 | 0,61 | 0,61 |
| D2 | CVSS | 9 | 12 | 0,66 | 1,00 |
| D2 | EPSS | 12 | 6 | 0,24 | 1,00 |
| D3 | CVSS | 8 | 2 | 0,11 | 0,35 |
| D3 | Luật tầng | 9 | 1 | 0,021 | 0,13 |
| D4 | EPSS | 0 | 1 | 1,00 | 1,00 |
| D5 | CVSS | 12 | 6 | 0,24 | 0,73 |
| D5 | Luật tầng | 15 | 5 | 0,041 | 0,25 |
| D5 | Hồi quy logistic | 3 | 9 | 0,15 | 0,73 |

Ở D1, bảng này chỉ hiệu chỉnh Holm cho 6 phép so sánh nên p sau Holm nhỏ hơn Bảng 7, vốn hiệu chỉnh cho 9 phép so sánh. Ví dụ GBM so với CVSS có Holm p = 0,087 ở đây nhưng 0,173 ở Bảng 7, còn GBM so với EPSS là 0,022 ở đây và 0,033 ở Bảng 7. Các con số trong phần tóm tắt, kết luận và slide đều lấy theo Bảng 7. Hai cách tính cho cùng kết luận. Ở D2 đến D5, số nhãn dương từ 11 đến 64, quá ít để một chênh lệch vài CVE có ý nghĩa thống kê. Vì vậy phần chạy trên tập khác chủ yếu cho biết **xu hướng**: mô hình học (GBM hoặc LR) thường đứng đầu hoặc gần đầu, trừ D4.

**Vì sao D4 khó.** D4 gồm CVE công bố năm 2023–2024, tức là đã cũ hai đến ba năm tại mốc test. Những CVE cũ mà bây giờ mới vào KEV thường là lỗ hổng bị phát hiện bị khai thác muộn; dữ liệu công khai lúc đó gần như không có dấu hiệu gì mới. Mô hình chỉ được học trên CVE công bố từ 2025 (tuổi dưới một năm ở các mốc train), nên nó coi "CVE già" là ít nguy hiểm. EPSS thì chấm điểm cho mọi CVE, kể cả CVE cũ, nên không gặp vấn đề này. Kết quả D4 cho thấy nếu muốn dùng cho CVE cũ, cần huấn luyện thêm trên CVE cũ.

- **Tổng kết:** GBM đứng nhất hoặc nhì ở 3/5 tập; mô hình học (GBM hoặc LR) tốt nhất ở D1, D3, D5; GBM có AP cao nhất ở D2, D3, D5. Trên D2–D5, McNemar sau Holm không có khác biệt có ý nghĩa vì quá ít nhãn dương. Hình: `experiments/cross_dataset_20261207T072426Z/fig_cross_dataset.png`. Kiểm tra: số D1 do `cross_dataset.py` tính khớp đúng 7/7 với lần chạy chính thức.

### 6.3 Ổn định theo mốc cắt và theo seed

![Stability](../experiments/final_20261206T061148Z/figures/fig_stability_cutoffs.png)

*Hình 10. Recall@5% theo từng mốc cắt.*

**Theo mốc cắt (Recall@5%, trung bình ± SD trên 4 mốc test):** GBM 0,508 ± 0,146; LR 0,479 ± 0,185; CVSS 0,408 ± 0,145; EPSS 0,323 ± 0,106. Ở 2026-06-01, GBM (0,47) thua CVSS (0,53). Ở 2026-07-01, GBM đạt 0,72 so với 0,52. Trên train, GBM đạt 0,881 in-sample nhưng chỉ 0,402 trên validation, tức có dấu hiệu quá khớp. LR chênh lệch ít hơn (0,447 / 0,393).

**Theo seed (10 seed, mỗi seed một mẫu âm khác nhau):**

- GBM: Recall@5% 0,501 ± 0,016 (min 0,479, max 0,532); AP 0,013 ± 0,004.
- LR: Recall@5% 0,482 ± 0,009; AP 0,019 ± 0,003.

**Bảng 10d. Độ ổn định theo seed** (10 seed, từ `results/seed_stability.csv`; trung bình ± độ lệch chuẩn, [min; max]).

| Mô hình | Recall@1% | Recall@5% | Recall@10% | AP |
|---|---|---|---|---|
| PITRank-GBM | 0,277 ± 0,030 [0,239; 0,314] | 0,501 ± 0,016 [0,479; 0,532] | 0,625 ± 0,034 [0,544; 0,656] | 0,013 ± 0,004 [0,009; 0,023] |
| Hồi quy logistic | 0,285 ± 0,014 [0,268; 0,307] | 0,482 ± 0,009 [0,470; 0,499] | 0,621 ± 0,015 [0,590; 0,638] | 0,019 ± 0,002 [0,016; 0,021] |

Mô hình cuối cùng là trung bình 10 seed nên ổn định hơn từng seed riêng lẻ (Recall@5% của trung bình là 0,508, cao hơn trung bình các seed 0,501). LR dao động ít hơn GBM vì hồi quy logistic ít phụ thuộc vào cách lấy mẫu nhãn âm.

![Seeds](../experiments/final_20261206T061148Z/figures/fig_seed_boxplot.png)

*Hình 11. Boxplot theo seed.*

### 6.4 Ablation

**Bảng 11. Bỏ từng nhóm đặc trưng** (3 seed, test).

| Bỏ nhóm | GBM Recall@5% | GBM AP | LR Recall@5% | LR AP |
|---|---|---|---|---|
| (đủ) | 0,518 | 0,011 | 0,479 | 0,020 |
| CVSS | 0,402 | 0,010 | 0,416 | 0,017 |
| EPSS | 0,460 | 0,013 | 0,287 | 0,001 |
| Exploit | 0,517 | 0,007 | 0,508 | 0,019 |
| Meta | 0,371 | 0,005 | 0,373 | 0,016 |

![Ablation](../experiments/final_20261206T061148Z/figures/fig_ablation.png)

*Hình 12. Recall@5% của LR và GBM khi bỏ từng nhóm đặc trưng.*

CVSS tại cutoff và nhóm meta đóng góp nhiều nhất cho GBM. EPSS rất quan trọng với LR. Nhóm Exploit gần như không giúp Recall@5%: chỉ 1,9% CVE mới có exploit EDB trước cutoff, và bằng chứng MSF bị bảo thủ (chỉ tính module có mod_time trước T).

### 6.5 Hiệu chuẩn và decision curve

**Hiệu chuẩn trên test (tỉ lệ dương 0,000256).**

| Mô hình | ECE | ECE (bin cùng tần suất) | Brier | Brier khi đoán bằng tỉ lệ dương | Xác suất dự đoán TB |
|---|---|---|---|---|---|
| Hồi quy logistic | 0,00017 | 0,00017 | 0,000255 | 0,000256 | 0,00043 |
| PITRank-GBM | 0,00045 | 0,00046 | 0,000259 | 0,000256 | 0,00071 |
| EPSS (xác suất thô) | 0,00604 | 0,00604 | 0,00147 | 0,000256 | 0,00630 |

**Bảng 10h. Hiệu chuẩn theo 10 nhóm cùng tần suất trên test** (mỗi nhóm khoảng 35.880 dòng; từ `results/reliability_bins.csv`).

| Nhóm (thấp → cao) | LR: xác suất dự đoán TB | LR: tỉ lệ dương thật | LR: số dương | GBM: xác suất dự đoán TB | GBM: tỉ lệ dương thật | GBM: số dương |
|---|---|---|---|---|---|---|
| 1 | 0,009% | 0,000% | 0 | 0,002% | 0,003% | 1 |
| 2 | 0,013% | 0,000% | 0 | 0,004% | 0,000% | 0 |
| 3 | 0,016% | 0,006% | 2 | 0,007% | 0,000% | 0 |
| 4 | 0,019% | 0,006% | 2 | 0,010% | 0,006% | 2 |
| 5 | 0,023% | 0,003% | 1 | 0,015% | 0,006% | 2 |
| 6 | 0,029% | 0,011% | 4 | 0,022% | 0,006% | 2 |
| 7 | 0,036% | 0,014% | 5 | 0,035% | 0,017% | 6 |
| 8 | 0,048% | 0,022% | 8 | 0,056% | 0,008% | 3 |
| 9 | 0,068% | 0,031% | 11 | 0,098% | 0,053% | 19 |
| 10 | 0,166% | 0,164% | 59 | 0,462% | 0,159% | 57 |

Ở nhóm cao nhất, LR dự đoán trung bình 0,166% và tỉ lệ dương thật là 0,164%, gần như khớp. GBM dự đoán 0,462% nhưng tỉ lệ thật chỉ 0,159%, tức cao gấp khoảng 2,9 lần. Cả hai mô hình dồn phần lớn nhãn dương vào nhóm cao nhất (59 và 57 trên 92), cho thấy khả năng xếp hạng tốt dù xác suất của GBM bị lệch.

EPSS dự đoán *khai thác trong 30 ngày*, không phải *vào KEV trong 90 ngày*. Vì vậy dùng thẳng EPSS làm xác suất KEV bị lệch cao khoảng 25 lần. GBM lệch cao khoảng 2,8 lần, và Brier của GBM (0,000259) còn kém hơn mức đoán bằng tỉ lệ dương (0,000256). LR gần đúng nhất. Decision curve cho thấy LR có net benefit dương ở ngưỡng 0,2–1%, còn GBM xấp xỉ 0 hoặc âm. Nếu cần xác suất để ra quyết định, nên dùng LR.

![Reliability](../experiments/final_20261206T061148Z/figures/fig_reliability.png)

*Hình 13. Đồ thị tin cậy.*

![DCA](../experiments/final_20261206T061148Z/figures/fig_decision_curve.png)

*Hình 14. Decision curve.*

**Bảng 10e. Net benefit tại một số ngưỡng** (từ `results/decision_curve.csv`; "vá tất cả" luôn âm ở các ngưỡng này).

| Ngưỡng t | LR | PITRank-GBM | EPSS (xác suất thô) | Vá tất cả |
|---|---|---|---|---|
| 0,2% | 0,000061 | 0,000009 | −0,001038 | −0,001747 |
| 0,4% | 0,000044 | −0,000008 | −0,000839 | −0,003759 |
| 0,6% | 0,000038 | −0,000021 | −0,000578 | −0,005778 |
| 1,0% | 0,000010 | −0,000024 | −0,000450 | −0,009842 |
| 2,0% | 0,000001 | −0,000025 | −0,000473 | −0,020147 |

Giá trị tuyệt đối rất nhỏ vì tỉ lệ dương chỉ 0,026%. Điều đáng chú ý là dấu: LR dương ở mọi ngưỡng trong bảng, GBM gần 0 hoặc âm, còn EPSS thô luôn âm vì xác suất của EPSS cao hơn nhiều so với khả năng vào KEV.

### 6.6 Giải thích bằng SHAP

TreeSHAP được tính trên toàn bộ 92 lượt dương (theo cặp CVE×mốc) của test và 3.000 lượt âm, với mô hình seed 0. Năm đặc trưng có mean|SHAP| lớn nhất: EPSS (0,664), tuổi CVE (0,590), CVSS (0,544), EPSS percentile (0,454), số tham chiếu (0,391). Trên các nhãn dương, CVSS và EPSS đẩy điểm lên mạnh nhất (SHAP trung bình +0,99 và +0,90).

![SHAP](../experiments/final_20261206T061148Z/figures/fig_shap_summary.png)

*Hình 15. SHAP summary plot.*

**Bảng 10f. Mức đóng góp của 17 đặc trưng theo SHAP** (từ `results/shap_importance.csv`).

| Đặc trưng | Mean \|SHAP\| | SHAP trung bình trên nhãn dương |
|---|---|---|
| epss | 0,664 | +0,898 |
| age_days | 0,590 | +0,465 |
| cvss | 0,544 | +0,988 |
| epss_pct | 0,454 | +0,625 |
| n_refs | 0,391 | +0,185 |
| cvss_v4 | 0,215 | +0,031 |
| epss_delta | 0,211 | +0,064 |
| nvd_analyzed | 0,129 | −0,062 |
| exploit_ref | 0,116 | +0,039 |
| pr_none | 0,113 | +0,062 |
| av_network | 0,078 | +0,006 |
| ac_low | 0,036 | −0,027 |
| cvss_nvd_source | 0,023 | +0,025 |
| edb_before | 0,020 | +0,052 |
| ui_none | 0,0002 | +0,0007 |
| has_cvss | 0 | 0 |
| msf_before | 0 | 0 |

Hai đặc trưng `has_cvss` và `msf_before` có SHAP bằng 0, tức mô hình không dùng đến. Với `msf_before`, lý do là rất ít CVE mới có module Metasploit trước mốc cắt. Kết quả SHAP khớp với ablation ở Bảng 11: nhóm EPSS, CVSS và meta (tuổi, số tham chiếu) quan trọng nhất, nhóm exploit đóng góp ít.

### 6.7 Phân tích lỗi

Ở ngân sách 5%, GBM bỏ sót 45/92 cặp dương. 38 trường hợp có EPSS < 0,01 *và* không có bằng chứng khai thác nào trước cutoff. 7 trường hợp có tín hiệu trung bình. Ví dụ: CVE-2026-33824 (Windows, CVSS 9,8, EPSS 0,0006) xếp hạng 16.985 tại 2026-06-01; CVE-2025-62593 (Ray, CVSS 9,4) bị sót ở hai mốc liên tiếp. Đây là các CVE "im lặng" cho tới khi CISA đưa vào KEV, và dữ liệu công khai tại thời điểm cutoff không giúp nhận ra chúng. Chi tiết trong `results/error_analysis.csv`.

**Bảng 10g. Một số CVE bị bỏ sót ở ngân sách 5%** (từ `results/error_analysis.csv`; "giới hạn" là số CVE được chọn ở mốc đó).

| Mốc | CVE | Sản phẩm | Hạng / giới hạn | CVSS | EPSS | Ngày vào KEV |
|---|---|---|---|---|---|---|
| 2026-06-01 | CVE-2026-34486 | Apache Tomcat | 6.366 / 3.793 | 7,5 | 0,0168 | 2026-08-04 |
| 2026-06-01 | CVE-2026-42271 | LiteLLM | 6.577 / 3.793 | 8,7 | 0,0002 | 2026-06-08 |
| 2026-06-01 | CVE-2026-21962 | Oracle HTTP Server | 6.624 / 3.793 | 10,0 | 0,0003 | 2026-08-24 |
| 2026-06-01 | CVE-2025-62593 | Anyscale Ray | 13.980 / 3.793 | 9,4 | 0,0001 | 2026-08-17 |
| 2026-06-01 | CVE-2026-33824 | Microsoft Windows | 16.985 / 3.793 | 9,8 | 0,0006 | 2026-08-18 |
| 2026-06-01 | CVE-2025-67038 | Lantronix firmware | 36.279 / 3.793 | 9,8 | 0,0004 | 2026-06-23 |
| 2026-06-01 | CVE-2025-68686 | Fortinet FortiOS | 69.109 / 3.793 | 5,9 | 0,0003 | 2026-07-27 |
| 2026-07-01 | CVE-2026-53266 | Linux kernel | 9.512 / 4.188 | 8,8 | 0,0013 | 2026-09-18 |
| 2026-07-01 | CVE-2025-25249 | Fortinet FortiOS | 10.429 / 4.188 | 9,8 | 0,0075 | 2026-09-09 |

Nhìn vào bảng, phần lớn CVE bị sót có CVSS cao (từ 7,5 trở lên) nhưng EPSS rất thấp và chưa có mã khai thác công khai. Một số CVE như CVE-2026-34486 (Tomcat) có EPSS tăng mạnh giữa hai mốc (từ 0,0168 lên 0,158) nhưng vẫn chưa đủ để vào top 5%. Điều này gợi ý rằng nếu có thêm tín hiệu về mức độ phổ biến của sản phẩm (ví dụ Windows, FortiOS được dùng rất rộng), mô hình có thể bắt được thêm một phần.

### 6.8 Thay thế Fig. 21 của bài báo (county → vendor)

Không có dữ liệu county, nên nhóm tính rủi ro = mean CVSS × mean EPSS theo **vendor CPE**, tại mốc 2026-09-01. CVSS là giá trị point-in-time, EPSS lấy ngày 2026-09-01.

- 4.641 vendor (53.895 CVE): mean 0,092, median 0,024.
- Chỉ xét vendor có ≥5 CVE: 1.198 vendor, mean 0,088, median 0,027.
- Bài báo: mean 0,586, median 0,0817 trên 1.003 county.

Phân phối của nhóm thấp hơn nhiều và lệch phải. Các vendor đứng đầu có 1 CVE với EPSS rất cao, ví dụ react-native-community (CVSS 9,8, EPSS 0,940, rủi ro 9,21), coreweave (9,3 × 0,973 = 9,05) và control-webpanel (9,0 × 0,997 = 8,97). Điều này cho thấy công thức trung bình nhân trung bình rất nhạy với đơn vị chỉ có một hoặc vài CVE; khi giới hạn vendor có từ 5 CVE trở lên, giá trị lớn nhất giảm từ 9,21 xuống 3,94. **Đây là phép thay thế, không phải tái lập.** Đơn vị, quần thể CVE và thời điểm đều khác bài báo.

![Vendor](../experiments/final_20261206T061148Z/figures/fig_vendor_risk.png)

*Hình 16. Phân phối rủi ro theo vendor.*

### 6.9 Thảo luận

1. **Rò rỉ có thật và đo được.** Cùng là chính sách "chỉ CVSS", Recall@5% đạt 0,464 với CVSS snapshot nhưng 0,408 với CVSS point-in-time. 17,6% CVE dương có điểm khác giữa hai cách lấy. Đánh giá giữa kỳ vì vậy đã lạc quan.
2. **EPSS không tối ưu cho mục tiêu "sắp vào KEV" trong quần thể CVE mới.** Trên validation, trọng số tốt nhất cho CVSS bằng 0, nhưng trên test CVSS lại tốt hơn EPSS. Điều này cho thấy thứ hạng giữa các chính sách không ổn định theo thời gian.
3. **Vì sao kết quả của nhóm ngược với Wang & Xu [9] về CVSS và EPSS.** Ở ngân sách 5%, [9] báo EPSS bắt 47–58% còn CVSS chỉ 8–16%. Trên dữ liệu của nhóm, CVSS (0,408) lại hơn EPSS (0,323). Khác biệt nằm ở *nguồn* của CVSS: [9] chỉ dùng vector v3 do NVD chấm. Phân tích độ nhạy (`results/cvss_source_sensitivity.csv`) cho thấy nếu chỉ giữ điểm khi vector được chọn là của NVD (16,2% số dòng test), Recall@5% của CVSS giảm còn **0,097**, gần với con số của [9]. Nếu bỏ v4.0 nhưng giữ mọi nguồn v3.x (kể cả CNA), Recall@5% là 0,414 (khoảng do hòa điểm 0,318–0,414). Như vậy độ phủ của CVSS do CNA cung cấp quyết định CVSS mạnh hay yếu. Kết luận "EPSS tốt hơn CVSS" phụ thuộc vào cách định nghĩa CVSS tại thời điểm cắt.

**Bảng 11b. Độ nhạy theo nguồn CVSS trên test** (từ `results/cvss_source_sensitivity.csv`).

| Cách lấy CVSS | Recall@5% | Khoảng do hòa điểm | Recall@10% | AP |
|---|---|---|---|---|
| Mọi nguồn, ưu tiên phiên bản cao nhất (cách chính của đề tài) | 0,408 | 0,204 – 0,434 | 0,574 | 0,007 |
| Chỉ giữ điểm khi vector được chọn do NVD chấm | 0,097 | 0,097 – 0,097 | 0,174 | 0,001 |
| Bỏ CVSS 4.0, chỉ dùng v3.x (mọi nguồn) | 0,414 | 0,318 – 0,414 | 0,537 | 0,010 |

Chỉ 16,2% số dòng test có vector được chọn do NVD chấm. Phần còn lại là điểm do CNA cung cấp. Nếu bỏ phần CNA thì đa số CVE mới không có điểm, và CVSS gần như không còn giá trị xếp hạng.
4. **Mô hình học có ích, nhưng mức cải thiện khiêm tốn.** Chỉ hơn có ý nghĩa so với các luật dựa trên EPSS. GBM và LR tương đương nhau.

### 6.10 So sánh với bài báo gốc và giảm các hạn chế của bài báo

Phần này đặt bài báo nền [1] và DT137 cạnh nhau. Mọi số liệu được tạo bằng lệnh `python -X utf8 src/final/paper_compare.py`, chạy trên lần chạy chính thức và dữ liệu thật đã tải. Kết quả nằm trong `experiments/paper_comparison_20261207T034012Z/`.

**Bảng 12. Bài báo [1] so với DT137 cuối kỳ.**

| Tiêu chí | Bài báo [1] | DT137 cuối kỳ |
|---|---|---|
| Kiểm chứng với khai thác thật | Không. Chỉ đo và vẽ, không có nhãn | Có. Nhãn là vào CISA KEV trong 90 ngày; test có 92 lượt dương / 54 CVE |
| Thời gian | Một lần chụp dữ liệu (tác giả nêu là hướng phát triển) | 20 mốc cắt hằng tháng; phát lại 1.186.999 sự kiện lịch sử NVD; 17,6% CVE dương có CVSS bị sửa sau mốc |
| Công thức điểm | mean CVSS × mean EPSS, cố định | CVSS×EPSS chỉ là một baseline. Recall@5% của CVSS×EPSS là 0,362 [0,270; 0,466], của PITRank-GBM là 0,508 [0,406; 0,607] |
| Nguồn dữ liệu | Shodan, Censys, NVD, EPSS | NVD, lịch sử NVD, EPSS, KEV, Exploit-DB, Metasploit; đo đóng góp từng nhóm bằng ablation |
| Thống kê | Thống kê mô tả (mean, median) | Bootstrap 2.000 lần, McNemar + Holm, ECE/Brier, decision curve, SHAP, 10 seed, 4 tập dữ liệu |
| Ghép CPE → CVE | Qua Shodan: 2.118 domain chỉ có CVE "Unknown"; truy vấn NVD API bị giới hạn | Bộ ghép offline trên feed NVD: 179.385 CVE, 698.538 điều kiện CPE, không gọi API |
| Báo động thừa ("high bound") | Thừa nhận, không đo | Đo được: vá mọi CVSS ≥ 7 thì 99,95% CVE bị đánh dấu không vào KEV trong 90 ngày |
| Tái lập | Dữ liệu Shodan/Censys không công khai đầy đủ | 100% dữ liệu công khai, có checksum, chạy bằng một lệnh, các lần chạy trùng từng byte |
| Phạm vi county / thiết bị thật | 3.095 county, 42.735 thiết bị | **Không có.** Không tái lập được Fig. 21; thay bằng vendor (mục 6.8) |

**Hạn chế 1: công thức điểm chưa được kiểm chứng.** Tác giả không kiểm tra CVE có điểm CVSS × EPSS cao có thực sự bị khai thác sau đó không. DT137 kiểm chứng trực tiếp trên tập test.

- Ở ngân sách 5%, cách chấm của bài báo (CVSS × EPSS ở cấp CVE) bắt được 36,2% CVE sắp vào KEV. PITRank-GBM bắt được 50,8%.
- Bootstrap ghép cặp cho chênh lệch +0,144, KTC 95% [0,032; 0,251]. Khoảng này không chứa 0.
- McNemar: GBM bắt được 19 cặp mà CVSS × EPSS bỏ sót; chiều ngược lại là 7 cặp, p = 0,029. Sau hiệu chỉnh Holm cho 9 phép so sánh, p = 0,145, nên **chưa đủ** để khẳng định chắc chắn.

**Hạn chế 2: chỉ một thời điểm.** Tác giả tự nêu "phát triển theo thời gian" là hướng tương lai. DT137 làm đúng việc này bằng 20 mốc cắt và cho thấy chụp một lần gây sai lệch: CVSS lấy từ snapshot cho Recall@5% là 0,464, trong khi CVSS đúng tại thời điểm chỉ đạt 0,408.

**Hạn chế 3: độ phủ CVE chỉ 32% số county.** Theo tác giả, nguyên nhân là Shodan gán "Unknown" cho CPE có phiên bản, còn việc truy vấn NVD trực tiếp "không khả thi do giới hạn truy vấn". Họ đề xuất truy vấn thẳng NVD từ CPE có phiên bản. DT137 hiện thực đề xuất này bằng `src/final/cpe_match.py`. Bộ ghép đọc phần `configurations/cpeMatch` của feed NVD (vendor, product, khoảng phiên bản), có thể giới hạn theo ngày công bố (point-in-time) và không gọi API.

- **Kiểm tra trên dữ liệu thật:** 674.924/674.935 phép kiểm tra biên phiên bản đạt. 11 trường hợp lệch đều là điều kiện tự mâu thuẫn trong NVD, ví dụ CVE-2024-50349 có `versionStartIncluding` = `versionEndExcluding` = 2.44.3.
- **Tốc độ:** khoảng 153 truy vấn/giây trên máy cá nhân, 0 lần gọi API. NVD API công khai chỉ cho 5 yêu cầu/30 giây nếu không có khóa, 50 yêu cầu/30 giây nếu có khóa (https://nvd.nist.gov/developers/start-here).
- **CPE trong Phụ lục 2 của bài báo:** IIS 10.0 và IIS 7.5 không khớp CVE nào trong feed 2023–2026. Ba CVE mà Shodan trả về cho IIS 7.5 đều là CVE-2010, nằm ngoài các feed đã tải. Các CPE không có phiên bản bị bỏ qua, giống quy tắc của bài báo.
**Bảng 12b. Kết quả ghép các CPE trong Phụ lục 2 của bài báo** (từ `appendix_cpe_matches.csv`).

| Mẫu | CPE | Có phiên bản | Số CVE tìm được (2023–2026) | Ghi chú |
|---|---|---|---|---|
| Mẫu 1 | cpe:/a:microsoft:internet_information_services:10.0 | Có | 0 | |
| Mẫu 1 | cpe:/a:jquery:jquery | Không | 0 | Bỏ qua, giống quy tắc của bài báo |
| Mẫu 1 | cpe:/o:microsoft:windows | Không | 0 | Bỏ qua |
| Mẫu 1 | cpe:/a:getbootstrap:bootstrap | Không | 0 | Bỏ qua |
| Mẫu 1 | cpe:/a:microsoft:internet_information_services | Không | 0 | Bỏ qua |
| Mẫu 2 | cpe:/o:microsoft:windows | Không | 0 | Bỏ qua |
| Mẫu 2 | cpe:/a:microsoft:internet_information_services:7.5 | Có | 0 | CVE do Shodan trả về đều là CVE-2010 |
| Mẫu 2 | cpe:/a:microsoft:internet_information_services | Không | 0 | Bỏ qua |

- **Giới hạn của phần này:** không có dữ liệu Shodan theo county, nên **không đo được** độ phủ county tăng lên bao nhiêu. Bộ ghép chỉ gỡ được rào cản mà tác giả nêu (thiếu CVE từ Shodan, giới hạn API) cho bất kỳ danh sách CPE có phiên bản nào.

**Hạn chế 4: kết quả là cận trên ("high bound").** Bản vá nội bộ không thấy được từ bên ngoài, nên hạn chế này không giải được khi không có dữ liệu bên trong tổ chức. DT137 chỉ giảm một phần, bằng cách đo mức báo động thừa trên 4 mốc test (`alarm_set.csv`):

| Cách chọn | Tỉ lệ ứng viên bị đánh dấu | Recall (vào KEV ≤ 90 ngày) |
|---|---|---|
| Vá mọi CVE có CVSS ≥ 7 | 45,4% | 0,867 |
| Vá mọi CVE có CVSS ≥ 9 | 9,5% | 0,564 |
| PITRank-GBM, top 10% | 10% | 0,662 |
| PITRank-GBM, top 5% | 5% | 0,508 |

**Chi tiết theo từng mốc** (tỉ lệ CVE bị đánh dấu / recall):

| Mốc | Ứng viên | Dương | CVSS ≥ 7 | CVSS ≥ 9 |
|---|---|---|---|---|
| 2026-06-01 | 75.850 | 15 | 43,5% / 0,933 | 9,0% / 0,733 |
| 2026-07-01 | 83.750 | 25 | 44,5% / 0,880 | 9,2% / 0,640 |
| 2026-08-01 | 93.485 | 26 | 46,2% / 0,846 | 9,7% / 0,500 |
| 2026-09-01 | 105.728 | 26 | 47,6% / 0,808 | 10,2% / 0,385 |

Vá theo CVSS ≥ 7 bắt được nhiều nhất, nhưng phải xử lý gần một nửa số CVE, và 99,95% số CVE bị đánh dấu không vào KEV trong 90 ngày. Với cùng khối lượng khoảng 10%, GBM bắt 0,662, cao hơn mức 0,564 của CVSS ≥ 9.

**Bảng 12c. Bài giữa kỳ so với bài cuối kỳ của DT137.**

| Tiêu chí | Giữa kỳ | Cuối kỳ |
|---|---|---|
| Số mốc cắt | 1 (17/06/2026) | 20 mốc hằng tháng + 1 mốc tái tạo giữa kỳ |
| Nguồn CVSS | Feed NVD tải tháng 9/2026 (lẫn thông tin sau mốc) | Phát lại 1.186.999 sự kiện lịch sử, đúng tại mốc |
| Số nhãn dương | 24 | 86 (train) / 75 (validation) / 92 (test) |
| Cách chấm điểm | Công thức 70:30 đặt tay | 8 chính sách, trọng số và tham số chọn trên validation |
| Mô hình học | Không | Hồi quy logistic và PITRank-GBM |
| Thống kê | Khoảng Wilson theo seed | Bootstrap 2.000 lần, McNemar + Holm, cận hòa điểm, hiệu chuẩn, decision curve, SHAP |
| Số tập dữ liệu đánh giá | 1 | 5 (D1–D5) |
| Unit test | 18 | 45 |
| Kết quả của công thức giữa kỳ trên test cuối kỳ | – | Recall@5% = 0,421 (vẫn dùng CVSS rò rỉ) |

**Tóm lại, DT137 hơn bài báo ở:**

- kiểm chứng bằng nhãn khai thác thật;
- tính đúng thời điểm;
- có kiểm định thống kê;
- tái lập được;
- hiện thực bước ghép CPE → CVE mà tác giả đề xuất.

**DT137 không hơn ở:** đo bề mặt tấn công thật của 3.095 county và góc nhìn mạng nội bộ. Hai nghiên cứu trả lời hai câu hỏi khác nhau: "county nào đang lộ lỗ hổng" và "lỗ hổng nào nên vá trước".

### 6.11 Tái lập và kiểm thử

Toàn bộ thực nghiệm chạy bằng lệnh, không có bước làm tay. Từ thư mục `DT137`:

| Lệnh | Việc làm | Thời gian |
|---|---|---|
| `python -X utf8 -m unittest discover -s tests -v` | Chạy 45 unit test | khoảng 10 giây |
| `python -X utf8 src/final/run_final.py` | Dựng dữ liệu, huấn luyện, đánh giá, vẽ hình | 402 giây |
| `python -X utf8 src/final/cross_dataset.py` | Chạy mô hình đã khóa trên D1–D5 | 368 giây |
| `python -X utf8 src/final/paper_compare.py` | So sánh với bài báo gốc, kiểm tra bộ ghép CPE | khoảng 5 phút |
| `python -X utf8 src/final/demo_final.py --top 10` | Demo: in bảng kết quả và top 10 CVE | vài giây |

**Cấu trúc mã nguồn.** Phần cuối kỳ gồm 11 file Python trong `src/final/` (tổng 2.434 dòng) và 2 công cụ trong `tools/`. Mỗi file làm một việc riêng để dễ kiểm tra:

| File | Số dòng | Việc làm |
|---|---|---|
| `tools/download_extra.py` | 432 | Tải dữ liệu từ các nguồn chính thức, ghi link, ngày tải, số dòng và SHA-256 vào manifest |
| `src/final/pit_build.py` | 528 | Phát lại lịch sử NVD, dựng bộ dữ liệu DT137-PIT-2025-2026 theo từng mốc cắt |
| `src/final/cvss_calc.py` | 99 | Chuẩn hóa vector và tính điểm CVSS 2.0, 3.0, 3.1 theo công thức của đặc tả |
| `src/final/evaluate_final.py` | 516 | Chia tập theo thời gian, chọn tham số trên validation, khóa lại rồi đánh giá test |
| `src/final/metrics_final.py` | 237 | Recall, AP, nDCG, workload, bootstrap, cận hòa điểm, McNemar + Holm, hiệu chuẩn, decision curve |
| `src/final/figures.py` | 254 | Vẽ các hình trong báo cáo |
| `src/final/run_final.py` | 190 | Lệnh chạy toàn bộ: kiểm tra checksum, chạy test, dựng dữ liệu, đánh giá, vẽ hình |
| `src/final/cross_dataset.py` | 180 | Chạy mô hình đã khóa trên 5 tập D1–D5 |
| `src/final/paper_compare.py` | 202 | So sánh với bài báo nền, đo báo động thừa, kiểm tra bộ ghép CPE |
| `src/final/cpe_match.py` | 119 | Bộ ghép CPE sang CVE chạy offline trên feed NVD |
| `src/final/vendor_risk.py` | 51 | Tính rủi ro theo vendor để thay cho Fig. 21 của bài báo |
| `src/final/demo_final.py` | 58 | Demo: in bảng kết quả và top CVE từ lần chạy đã lưu |
| `tools/kiem_tra_so_lieu.py` | 89 | In mọi con số chính của báo cáo kèm tên file nguồn |

Mỗi lần chạy tạo một thư mục `experiments/final_<thời gian UTC>/` gồm: `dataset/` (bộ dữ liệu đã dựng và file kiểm tra), `results/` (mọi bảng kết quả dạng CSV và JSON), `figures/` (hình), `run.log` (nhật ký chạy), `tests.log` (kết quả unit test) và `run_manifest.json` (checksum của dữ liệu vào, mã nguồn và kết quả). Nhờ vậy mỗi con số trong báo cáo đều dò ngược được về một file cụ thể.

**Kết quả demo.** Lệnh demo in bảng kết quả chính và top 10 CVE mà PITRank-GBM xếp cao nhất ở mốc 2026-09-01 (mốc test cuối). Bảng dưới đây chép từ kết quả lệnh `python -X utf8 src/final/demo_final.py --top 10`.

**Bảng 13. Top 10 CVE do PITRank-GBM xếp hạng tại mốc 2026-09-01.**

| Hạng | CVE | P(vào KEV ≤ 90 ngày) | CVSS | EPSS | Mã Exploit-DB trước T | Module Metasploit trước T | Vào KEV thật |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-14476 | 0,157 | 8,0 | 0,007 | 0 | 0 | Không |
| 2 | CVE-2026-64638 | 0,154 | 8,9 | 0,312 | 0 | 0 | Không |
| 3 | CVE-2026-16723 | 0,137 | 9,0 | 0,160 | 0 | 0 | Không |
| 4 | CVE-2026-53413 | 0,121 | 8,3 | 0,056 | 0 | 0 | Không |
| 5 | CVE-2026-76139 | 0,103 | 8,0 | 0,004 | 0 | 0 | Không |
| 6 | CVE-2026-46300 | 0,102 | 7,8 | 0,095 | 1 | 1 | **Có** |
| 7 | CVE-2026-59726 | 0,097 | 10,0 | 0,069 | 0 | 0 | Không |
| 8 | CVE-2026-6875 | 0,090 | 9,5 | 0,776 | 0 | 0 | Không |
| 9 | CVE-2026-55173 | 0,083 | 8,1 | 0,034 | 0 | 0 | Không |
| 10 | CVE-2026-16144 | 0,083 | 8,1 | 0,007 | 0 | 0 | Không |

Trong top 10 chỉ có 1 CVE thật sự vào KEV trong 90 ngày. Điều này đúng với tỉ lệ dương rất thấp: ở mốc này có 105.728 ứng viên nhưng chỉ 26 CVE dương. Xác suất cao nhất mà mô hình đưa ra chỉ khoảng 0,16, nghĩa là mô hình cũng "biết" mình không chắc chắn. Giá trị của mô hình nằm ở việc gom được nhiều CVE dương vào vài phần trăm đầu danh sách, chứ không phải đoán đúng từng CVE.

**Các nhóm unit test (45 test).** 18 test của giai đoạn giữa kỳ kiểm tra cách tính recall, nDCG, workload, kiểm định ghép cặp, khoảng Wilson, cách xử lý dữ liệu lỗi (NaN, mã CVE sai định dạng, nhãn sai), chống đường dẫn vượt thư mục và phát hiện file bị sửa so với manifest. Một test quan trọng là `test_future_label_cannot_change_score_or_order`: đổi nhãn tương lai không được làm thay đổi điểm hay thứ tự xếp hạng. 20 test cuối kỳ kiểm tra công thức CVSS 2.0 và 3.x theo giá trị trong đặc tả, việc phát lại lịch sử chỉ dùng sự kiện trước mốc (`test_cvss_uses_only_past_events`, `test_later_change_applied_only_after`), khoảng cách ly giữa các tập (`test_split_embargo`), cận hòa điểm, bootstrap, Holm, McNemar, hiệu chuẩn và việc không bao giờ gán nhãn dương cho CVE đã ở KEV trước mốc. 7 test còn lại kiểm tra bộ ghép CPE sang CVE, trong đó có test giới hạn theo thời điểm công bố.

**Kiểm tra tái lập.** Bốn lần chạy độc lập (ba lần ngày 05/12/2026 và lần chính thức ngày 06/12/2026) cho các bảng kết quả trùng nhau từng byte. Script `cross_dataset.py` tính lại D1 và cho đúng 7/7 giá trị Recall@5% như lần chạy chính thức. Script `tools/kiem_tra_so_lieu.py` in mọi con số chính trong báo cáo kèm tên file nguồn, để có thể dò từng số.

## 7. Hạn chế, kết luận, tài liệu tham khảo

### 7.1 Hạn chế

- Quần thể chỉ gồm CVE được NVD nhận từ 2025. CVE cũ (rất nhiều mục KEV) chỉ có trong D4, và D4 dùng CVSS snapshot (rò rỉ).
- Nhãn KEV là đại diện chưa đầy đủ của "bị khai thác". CVE không vào KEV không có nghĩa là không bị khai thác.
- Bằng chứng Metasploit bị bảo thủ, vì không có ngày thêm module. Ngày của Exploit-DB lấy max(date_published, date_added).
- Ít nhãn dương: 86/75/92 lượt; 52/41/54 CVE khác nhau. Một CVE có thể dương ở nhiều mốc liên tiếp. Bootstrap coi các lượt này độc lập, nên có thể đánh giá thấp bất định.
- SSVC không dùng được do lịch sử NVD chỉ ghi nhận từ 17/06/2026. 2.609 lệnh xóa CVSS trong lịch sử không khớp vector nào; 0,43% CVE có trạng thái phát lại khác snapshot.
- Ngưỡng τ* của GBM không giữ được ngân sách khi phân phối thay đổi.
- So với bài báo [1]: DT137 không đo bề mặt tấn công theo county và không có góc nhìn nội bộ. Bộ ghép CPE → CVE mới được kiểm tra trên điều kiện CPE của NVD và các CPE trong phụ lục bài báo, chưa chạy trên dữ liệu Shodan thật của county. Feed chỉ gồm CVE 2023–2026.
- Giao thức được chốt trong cùng phiên làm việc với lần chạy test đầu tiên. Có một thay đổi sau lần chạy thử nhanh: bỏ nhóm SSVC. Lý do là nhóm này bằng 0 ở train, không phải do kết quả test. Không có đăng ký trước.

### 7.2 Kết luận

Nhóm xây dựng bộ dữ liệu DT137-PIT-2025-2026 gồm 20 mốc cắt hằng tháng, 693.342 dòng train/validation/test và 253 lượt dương. CVSS tại từng thời điểm được tái dựng từ 1,19 triệu sự kiện lịch sử NVD, khớp 99,57% với snapshot. Dưới giao thức đóng băng trên validation:

- PITRank-GBM đạt Recall@5% = 0,508 [0,406; 0,607] trên test.
- Kết quả này tốt hơn có ý nghĩa so với EPSS và các tổ hợp tuyến tính dựa trên EPSS (Holm p = 0,033 với EPSS và CVSS+EPSS, 0,041 với CVSS+EPSS+Exploit).
- Chưa vượt có ý nghĩa CVSS point-in-time (Holm p = 0,173), công thức CVSS×EPSS của bài báo (Holm p = 0,145) và hồi quy logistic (Holm p = 0,86).

Bài làm cũng định lượng được rò rỉ của cách làm giữa kỳ và độ bất định do hòa điểm của CVSS. Mọi kết quả tái lập được bằng một lệnh, và ba lần chạy cho kết quả trùng khớp từng byte.

**Trả lời các câu hỏi nghiên cứu.**

- **RQ1.** Cách lấy CVSS từ bản tải muộn làm Recall@5% của chính sách "chỉ CVSS" tăng từ 0,408 lên 0,464, và 17,6% CVE dương có điểm khác nhau giữa hai cách lấy. Đánh giá giữa kỳ vì vậy lạc quan hơn thực tế.
- **RQ2.** PITRank-GBM bắt 50,8% CVE sắp vào KEV khi vá 5%, cao hơn công thức CVSS × EPSS của bài báo (36,2%) và EPSS (32,3%). Chênh lệch với EPSS có ý nghĩa sau Holm; với CVSS × EPSS thì bootstrap có ý nghĩa nhưng McNemar sau Holm chưa đủ.
- **RQ3.** Trên 5 tập, mô hình học (GBM hoặc LR) tốt nhất ở D1, D3, D5 và GBM có AP cao nhất ở D2, D3, D5. Mô hình chưa tốt trên CVE cũ (D4).
- **RQ4.** Recall@5% theo seed là 0,501 ± 0,016, khá ổn định; nhưng theo mốc cắt dao động mạnh (0,385 đến 0,720). EPSS, CVSS, tuổi CVE và số tham chiếu là các đặc trưng quan trọng nhất.

**Bài học rút ra.** Điều nhóm thấy rõ nhất qua đề tài là cách đánh giá quan trọng không kém mô hình. Cùng một chính sách CVSS, chỉ đổi cách lấy dữ liệu đã làm kết quả lệch gần 6 điểm phần trăm; cùng một bộ dữ liệu, thứ hạng giữa CVSS và EPSS đảo ngược giữa validation và test. Nếu chỉ báo một con số trên một mốc như bài giữa kỳ, rất dễ rút ra kết luận sai.

### 7.3 Hướng phát triển

- **Thêm dữ liệu CVE cũ để huấn luyện.** Lịch sử NVD mà nhóm tải chỉ bắt đầu từ 2025, nên mô hình chưa học được CVE cũ. Tải thêm lịch sử từ các năm trước sẽ giúp cải thiện kết quả trên D4.
- **Cập nhật mô hình theo tháng.** Vì thứ hạng giữa các chính sách thay đổi theo thời gian, nên huấn luyện lại định kỳ với các mốc mới thay vì dùng một mô hình cố định.
- **Hiệu chỉnh ngưỡng theo phân phối mới.** Ngưỡng τ\* của GBM không giữ đúng ngân sách khi sang test. Có thể chọn ngưỡng theo phần trăm thay vì theo điểm tuyệt đối.
- **Thêm nguồn tín hiệu khai thác.** Ví dụ dữ liệu honeypot, các báo cáo threat intelligence công khai hoặc mức độ phổ biến của sản phẩm, để bắt được các CVE "im lặng" như ở mục 6.7.
- **Kết hợp với dữ liệu tài sản.** Nếu có danh sách CPE thật của một tổ chức, có thể dùng bộ ghép CPE sang CVE (mục 6.10) để chỉ xếp hạng các CVE ảnh hưởng đến tổ chức đó, gần với ý tưởng của bài báo nền [1].

### 7.4 Tài liệu tham khảo (DOI đã kiểm tra qua Crossref)

[1] C. Harry, I. Sivan-Sevilla, M. McDermott, "Measuring the size and severity of the integrated cyber attack surface across US county governments," *Journal of Cybersecurity*, 11(1), tyae032, 2025. https://doi.org/10.1093/cybsec/tyae032

[2] J. Jacobs, S. Romanosky, B. Edwards, I. Adjerid, M. Roytman, "Exploit Prediction Scoring System (EPSS)," *Digital Threats: Research and Practice*, 2(3), pp. 1–17, 2021. https://doi.org/10.1145/3436242

[3] J. Jacobs, S. Romanosky, O. Suciu, B. Edwards, A. Sarabi, "Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights," *IEEE EuroS&PW*, pp. 194–206, 2023. https://doi.org/10.1109/EuroSPW59978.2023.00027

[4] J. Jacobs, S. Romanosky, I. Adjerid, W. Baker, "Improving vulnerability remediation through better exploit prediction," *Journal of Cybersecurity*, 6(1), tyaa015, 2020. https://doi.org/10.1093/cybsec/tyaa015

[5] M. Bozorgi, L. K. Saul, S. Savage, G. M. Voelker, "Beyond heuristics: learning to classify vulnerabilities and predict exploits," *Proc. 16th ACM SIGKDD International Conference on Knowledge Discovery and Data Mining*, pp. 105–114, 2010. https://doi.org/10.1145/1835804.1835821

[6] L. Allodi, F. Massacci, "Comparing Vulnerability Severity and Exploits Using Case-Control Studies," *ACM Transactions on Information and System Security*, 17(1), pp. 1–20, 2014. https://doi.org/10.1145/2630069

[7] J. Spring, E. Hatleback, A. Householder, A. Manion, D. Shick, "Time to Change the CVSS?," *IEEE Security & Privacy*, 19(2), pp. 74–78, 2021. https://doi.org/10.1109/MSEC.2020.3044475

[8] H. Chen, R. Liu, N. Park, V. S. Subrahmanian, "Using Twitter to Predict When Vulnerabilities will be Exploited," *Proc. 25th ACM SIGKDD International Conference on Knowledge Discovery & Data Mining*, pp. 3143–3152, 2019. https://doi.org/10.1145/3292500.3330742

[9] Y. Wang, Y. Xu, "Do Machine-Learning Fusion Models Improve Vulnerability Prioritization? A Time-Aligned Budget-Aware Evaluation of CVSS, EPSS, and CISA KEV," *IEEE Access*, 14, pp. 169574–169593, 2026. https://doi.org/10.1109/ACCESS.2026.3745734

[10] S. Kaufman, S. Rosset, C. Perlich, O. Stitelman, "Leakage in data mining: Formulation, detection, and avoidance," *ACM Transactions on Knowledge Discovery from Data*, 6(4), pp. 1–21, 2012. https://doi.org/10.1145/2382577.2382579

[11] J. H. Friedman, "Greedy function approximation: A gradient boosting machine," *The Annals of Statistics*, 29(5), pp. 1189–1232, 2001. https://doi.org/10.1214/aos/1013203451

[12] B. Efron, "Bootstrap Methods: Another Look at the Jackknife," *The Annals of Statistics*, 7(1), pp. 1–26, 1979. https://doi.org/10.1214/aos/1176344552

[13] Q. McNemar, "Note on the sampling error of the difference between correlated proportions or percentages," *Psychometrika*, 12(2), pp. 153–157, 1947. https://doi.org/10.1007/BF02295996

[14] K. Järvelin, J. Kekäläinen, "Cumulated gain-based evaluation of IR techniques," *ACM Transactions on Information Systems*, 20(4), pp. 422–446, 2002. https://doi.org/10.1145/582415.582418

[15] J. Davis, M. Goadrich, "The relationship between Precision-Recall and ROC curves," *Proc. 23rd International Conference on Machine Learning (ICML)*, pp. 233–240, 2006. https://doi.org/10.1145/1143844.1143874

[16] M. Pakdaman Naeini, G. Cooper, M. Hauskrecht, "Obtaining Well Calibrated Probabilities Using Bayesian Binning," *Proc. AAAI*, 29(1), 2015. https://doi.org/10.1609/aaai.v29i1.9602

[17] G. W. Brier, "Verification of forecasts expressed in terms of probability," *Monthly Weather Review*, 78(1), pp. 1–3, 1950. https://doi.org/10.1175/1520-0493(1950)078%3C0001:VOFEIT%3E2.0.CO;2

[18] A. J. Vickers, E. B. Elkin, "Decision Curve Analysis: A Novel Method for Evaluating Prediction Models," *Medical Decision Making*, 26(6), pp. 565–574, 2006. https://doi.org/10.1177/0272989X06295361

[19] S. M. Lundberg, G. Erion, H. Chen, A. DeGrave, J. M. Prutkin và cs., "From local explanations to global understanding with explainable AI for trees," *Nature Machine Intelligence*, 2(1), pp. 56–67, 2020. https://doi.org/10.1038/s42256-019-0138-9

[20] S. Holm, "A Simple Sequentially Rejective Multiple Test Procedure," *Scandinavian Journal of Statistics*, 6(2), 65–70, 1979. Bài này không có DOI trên Crossref; bản lưu trên JSTOR: https://www.jstor.org/stable/4615733

**Dữ liệu:**

- [D1] NVD Data Feeds, https://nvd.nist.gov/vuln/data-feeds
- [D2] NVD CVE Change History API, https://nvd.nist.gov/developers/vulnerabilities (API `cvehistory/2.0`)
- [D3] FIRST EPSS, https://www.first.org/epss/data ; https://epss.empiricalsecurity.com/epss_scores-2026-06-17.csv.gz
- [D4] CISA Known Exploited Vulnerabilities Catalog, https://github.com/cisagov/kev-data
- [D5] Exploit-DB, https://gitlab.com/exploit-database/exploitdb
- [D6] Metasploit Framework, https://github.com/rapid7/metasploit-framework
- [D7] FIRST, Common Vulnerability Scoring System v3.1: Specification Document, https://www.first.org/cvss/v3.1/specification-document
- [D8] FIRST, Common Vulnerability Scoring System v4.0: Specification Document, https://www.first.org/cvss/v4.0/specification-document
- [D9] CVE Program, Overview, https://www.cve.org/About/Overview
