"""Render the report from verified experiment CSVs. Optional: reportlab, pypdf."""
import csv
import json
import statistics
import sys
from pathlib import Path
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "experiments" / "final_run"
OUT = ROOT / "output"
OUT.mkdir(exist_ok=True)
FONT = Path("C:/Windows/Fonts")
pdfmetrics.registerFont(TTFont("Arial", str(FONT/"arial.ttf")))
pdfmetrics.registerFont(TTFont("ArialBold", str(FONT/"arialbd.ttf")))
pdfmetrics.registerFontFamily("Arial", normal="Arial", bold="ArialBold", italic="Arial", boldItalic="ArialBold")
body = ParagraphStyle("Body", fontName="Arial", fontSize=10.8, leading=16, spaceAfter=10)
small = ParagraphStyle("Small", parent=body, fontSize=9, leading=12, spaceAfter=0)
heading = ParagraphStyle("Heading", fontName="ArialBold", fontSize=21, leading=27, spaceAfter=18, textColor=colors.HexColor("#142f46"))
subheading = ParagraphStyle("Subheading", fontName="ArialBold", fontSize=12, leading=17, spaceAfter=8)


def rows(name):
    with (RUN/f"{name}.csv").open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


audit = json.loads((RUN/"data_audit.json").read_text(encoding="utf-8"))
meta = json.loads((RUN/"run_metadata.json").read_text(encoding="utf-8"))
assert meta["status"] == "completed"
summary, workloads, intervals, tests, positive = [rows(n) for n in ("summary", "workloads", "recall_intervals", "paired_tests", "positive_ranks")]
main = [r for r in summary if r["cohort"] == "all_candidates"]
main_names = ["CVSS", "CVSS_EPSS", "CVSS_EPSS_KEV"]
short = {"CVSS":"CVSS", "CVSS_EPSS":"CVSS + EPSS", "CVSS_EPSS_KEV":"CVSS + EPSS + KEV", "CVSS_EPSS_30_70":"CVSS:EPSS 30:70", "CVSS_EPSS_50_50":"CVSS:EPSS 50:50", "CVSS_EPSS_70_30":"CVSS:EPSS 70:30", "CVSS_EPSS_625_375":"CVSS:EPSS 62,5:37,5", "CVSS_X_EPSS":"CVSS × EPSS (xác suất)", "EPSS_ONLY":"EPSS percentile"}
def pct(v): return f"{100*float(v):.2f}%"
def f(v): return f"{float(v):.4f}"
def mean_work(policy, cohort="all_candidates"):
    return statistics.mean(float(r["workload_cves"]) for r in workloads if r["policy"]==policy and r["cohort"]==cohort)

story, markdown = [], []
page_count = 0


def section(title):
    global page_count
    if page_count:
        story.append(PageBreak())
    page_count += 1
    story.append(Paragraph(escape(title), heading))
    markdown.append("\n## "+title+"\n")


def para(text):
    story.append(Paragraph(escape(text), body))
    markdown.append(text+"\n")


def sub(title):
    story.append(Paragraph(escape(title), subheading))
    markdown.append("### "+title+"\n")


def table(headers, data, widths=None):
    cells = [[Paragraph(escape(str(v)), small) for v in row] for row in [headers]+data]
    t = Table(cells, colWidths=widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e4edf3")),("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),7),("RIGHTPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),6),("BOTTOMPADDING",(0,0),(-1,-1),6),("LINEBELOW",(0,0),(-1,0),.7,colors.HexColor("#8197a6")),("LINEBELOW",(0,1),(-1,-1),.3,colors.HexColor("#d9e0e5"))]))
    story.extend([t, Spacer(1,12)])
    markdown.extend(["| "+" | ".join(headers)+" |", "| "+" | ".join("---" for _ in headers)+" |"])
    markdown.extend("| "+" | ".join(str(v) for v in row)+" |" for row in data)
    markdown.append("")


section("Ưu tiên CVE bằng CVSS, EPSS và CISA KEV")
sub("Báo cáo thực nghiệm giữa kỳ - Đề tài DT137")
para("Báo cáo trình bày nguyên mẫu xếp hạng CVE và đánh giá hồi cứu trên các snapshot NVD, FIRST EPSS và CISA KEV được cung cấp. Mục tiêu là so sánh các chính sách ưu tiên minh bạch với baseline chỉ dùng CVSS, đồng thời kiểm tra giới hạn của việc dùng KEV làm nhãn đánh giá.")
table(["Phạm vi", "Giá trị"], [["Cutoff", "17/06/2026, cuối ngày UTC"], ["Kết thúc cửa sổ nhãn", "24/09/2026, cuối ngày UTC"], ["Ứng viên", f"{audit['candidate_count']:,} CVE"], ["Nhãn future KEV", str(audit['future_kev_count'])], ["Môi trường", "Python 3.12, luồng chính không cần thư viện ngoài"]], [180,330])
para("Kết quả chính: trên tập tất cả ứng viên, CVSS+EPSS 70:30 có Recall@100 bằng 12,50%, so với trung bình 5,56% của CVSS. Chính sách 50:30:20 có thêm historical KEV đạt 0% theo mục tiêu future KEV ở K=100. Những con số này là kết quả mô tả trên snapshot cụ thể, không tự động chứng minh ưu thế trong triển khai.")
para("Giới hạn quan trọng nhất là CVSS được lấy từ NVD cập nhật sau cutoff. Toàn bộ 24 future KEV nằm trong nhóm bản ghi cập nhật sau cutoff, nên lọc nhóm đó sẽ làm mất hết nhãn dương. Báo cáo giữ nguyên kết quả và công bố giới hạn thay vì tuyên bố đã khử hoàn toàn rò rỉ thời gian.")
para("Phiên bản hoàn thiện: 14/10/2026. Thông tin sinh viên, lớp và giảng viên do người nộp bổ sung theo mẫu của môn học; báo cáo không tự gán tên tác giả.")

section("1. Bài toán và câu hỏi nghiên cứu")
para("Danh sách CVE có thể dài hơn nhiều so với số mục một nhóm vận hành có thể xem xét trong một chu kỳ. Một điểm severity cao cho biết mức nghiêm trọng theo thang chấm điểm, nhưng chưa mô tả đầy đủ khả năng được đưa vào danh sách khai thác thực tế. DT137 xem xét liệu việc bổ sung tín hiệu EPSS và KEV có thay đổi chất lượng danh sách ưu tiên hay không.")
table(["Câu hỏi", "Phép so sánh"], [["RQ1", "CVSS+EPSS so với CVSS-only trên cùng cohort"], ["RQ2", "Có/không thưởng historical KEV; tất cả ứng viên so với chỉ CVE chưa có KEV"], ["RQ3", "Trọng số, seed phá hòa và cohort có ảnh hưởng đến kết luận hay không"]], [85,425])
para("H1 kỳ vọng CVSS+EPSS có Recall@100 cao hơn và workload50 thấp hơn CVSS. H2 dự kiến thưởng điểm cho KEV đã biết có thể làm giảm số future KEV nằm trong top K. H3 dự kiến kết quả phụ thuộc quần thể và trọng số, vì vậy một cấu hình đạt điểm cao không đủ để khẳng định tối ưu.")
para("Đối tượng đánh giá là CVE được công bố đến cutoff trong hai feed năm 2025 và 2026, đáp ứng điều kiện chất lượng dữ liệu. Đầu ra là thứ tự CVE, không phải xác suất tổ chức bị tấn công, thiệt hại tiền tệ hoặc kế hoạch vá từng máy.")
para("Các câu hỏi và tiêu chí được hoàn thiện sau khi bài đã có kết quả sơ bộ. Báo cáo công khai tính hậu nghiệm này. Một nghiên cứu xác nhận tiếp theo cần khóa cấu hình trước một cửa sổ đánh giá mới và tránh dùng nhãn của cửa sổ đó để chọn trọng số.")

section("2. Tái lập có chọn lọc và đóng góp")
para("Bài báo nền là công trình của Harry, Sivan-Sevilla và McDermott, Journal of Cybersecurity, 2025, DOI 10.1093/cybsec/tyae032. Phiếu đọc và nguồn chính thức nằm trong research_paper_summary.md. DT137 chọn tái lập khâu liên kết CVE với thông tin severity và exploitability, đồng thời thay đổi đơn vị phân tích sang ranking cấp CVE.")
table(["Thành phần", "Mức tái lập"], [["Nối ID CVE với CVSS và EPSS", "Triển khai bằng dữ liệu công khai cục bộ"], ["Tích severity và probability", "Biến thể CVSS_X_EPSS ở cấp CVE"], ["Domain, IP, CPE và county", "Không tái lập vì không có dữ liệu tương ứng"], ["Metric cấp county", "Không so sánh trực tiếp với Recall@K"], ["KEV theo thời gian", "Phần mở rộng của DT137"], ["Ablation, cohort, kiểm thử", "Phần bổ sung để kiểm tra ranking và khả năng tái lập"]], [220,290])
para("Không có căn cứ để tuyên bố đã tái lập toàn bộ bài báo hoặc vượt kết quả của bài báo. Chỉ số rủi ro tổng hợp và chất lượng ranking giải quyết những câu hỏi khác nhau. Biến thể tích dùng xác suất EPSS thật; các biến thể tuyến tính dùng percentile. Hai loại điểm phải được đặt tên rõ ràng.")
para("Đóng góp của nguyên mẫu nằm ở luồng chạy có cấu hình tập trung, kiểm tra đầu vào, lưu mọi seed, xuất nhãn và rank để phân tích lỗi, bổ sung một ablation giữ nguyên tỉ lệ hai trọng số và định lượng bất định. Các đóng góp này hỗ trợ kiểm tra bài làm mà không cần truy cập một hạ tầng đang hoạt động.")

section("3. Nguồn dữ liệu và provenance")
table(["Nguồn", "Dữ liệu sử dụng", "Mốc nguồn"], [["NVD 2025", "45.311 CVE, JSON 2.0", "Timestamp 25/09/2026"], ["NVD 2026", "63.170 CVE, JSON 2.0", "Timestamp 24/09/2026"], ["EPSS", "341.232 dòng trong snapshot", "score_date 17/06/2026"], ["KEV", "1.723 dòng trong file nguồn", "Manifest ghi 24/09/2026"]], [90,210,210])
para("Nguồn NVD: https://nvd.nist.gov/vuln/data-feeds . Nguồn EPSS: https://www.first.org/epss/data . Nguồn KEV: https://github.com/cisagov/kev-data . Ngày tài liệu được đối chiếu là 14/10/2026. Snapshot thực nghiệm được giữ nguyên, không thay bằng bản mới nhất trên mạng.")
para("Timestamp trong feed NVD không phải ngày tải. Ngày tải thực tế không được lưu ở bài ban đầu, vì vậy ghi là chưa xác định. Header EPSS ghi model_version v2026.06.15 và score_date 2026-06-17T12:03:21Z. Đối với KEV, nhãn snapshot của manifest chưa có commit hash để đối chiếu độc lập với kho từ xa.")
para("SHA256 kiểm tra tính nhất quán giữa file và manifest được cung cấp. Nó không chứng minh nguồn gốc nếu cả file lẫn manifest cùng bị sửa. Bộ dữ liệu được tái lập cục bộ từ các file khớp checksum; tải lại cùng địa chỉ NVD ở thời điểm khác có thể cho dữ liệu khác.")
para("Kho KEV công bố CC0. EPSS cho phép truy cập miễn phí nhưng trang dữ liệu được kiểm tra chưa xác định rõ quyền phân phối lại. Điều khoản NVD chưa được xác minh đầy đủ trong lần rà soát tự động. Chi tiết và liên kết điều khoản được ghi trong docs/DATA_SOURCES.md; không gán giấy phép phỏng đoán.")

section("4. Schema và ý nghĩa các trường")
table(["Trường", "Ý nghĩa và miền giá trị"], [["cve", "ID CVE chuẩn, duy nhất trong candidate"], ["published", "Thời điểm công bố theo NVD"], ["last_modified", "Thời điểm sửa bản ghi NVD, không chỉ riêng CVSS"], ["cvss", "Điểm severity trong [0,10]"], ["cvss_normalized", "cvss / 10, trong [0,1]"], ["cvss_version", "4.0, 3.1, 3.0 theo thứ tự ưu tiên"], ["epss_17_06", "Xác suất EPSS từ snapshot cutoff"], ["epss_percentile_17_06", "Percentile EPSS, dùng cho điểm tuyến tính"], ["kev_before_cutoff", "1 nếu dateAdded không sau cutoff"], ["future_kev", "1 nếu cutoff < dateAdded <= cuối cửa sổ"], ["kev_date_added", "Ngày được thêm vào KEV, chỉ dùng tạo nhãn/audit"], ["cvss_modified_after_cutoff", "Cờ lastModified của bản ghi sau cutoff"]], [185,325])
para("Tên hai cột EPSS giữ hậu tố 17_06 để tương thích với bài gốc; nguồn và ngày thực tế vẫn được kiểm tra bằng cấu hình và header. Không được chỉ đổi tên file snapshot rồi coi là dữ liệu của cutoff khác. Nếu mở rộng schema cho nhiều thời điểm, nên chuyển sang tên trường không gắn ngày và lưu ngày trong metadata.")
para("future_kev và kev_date_added không tham gia hàm score. historical KEV có thể dùng làm đặc trưng vì nhãn này được tách bằng cutoff. Mỗi cờ nhị phân phải là 0 hoặc 1; NaN, infinity và giá trị ngoài miền bị từ chối.")

section("5. Chuẩn bị dữ liệu và loại bản ghi")
table(["Bước/nhóm", "Số lượng"], [["CVE NVD duy nhất", str(audit["raw_unique_nvd"])], ["Trùng giữa hai feed", str(audit["duplicate_nvd"])] ] + [[k, str(v)] for k,v in audit["exclusion_reasons"].items()] + [["Candidate cuối",str(audit["candidate_count"])], ["Tổng bản ghi bị loại",str(audit["excluded_count"])]], [360,150])
para("Mã đọc NVD theo từng feed, chuẩn hóa ID và xử lý trùng bằng thời điểm cập nhật mới nhất. CVSS chọn theo thứ tự 4.0, 3.1, 3.0 rồi 2.0, giữ quy tắc chọn provider đầu tiên của bài ban đầu. Đây là lựa chọn triển khai cần công bố vì các provider và phiên bản có thể chấm điểm khác nhau.")
para("Bước chuẩn bị chỉ giữ CVE công bố đến cutoff, chưa bị REJECTED, có CVSS và EPSS hợp lệ. Các lý do loại được ghi vào excluded.csv. Mỗi bản ghi chỉ được tính ở lý do đầu tiên gặp theo thứ tự kiểm tra; các nhóm loại là phân hoạch, không phải số đếm độc lập của mọi lỗi có thể có trên một bản ghi.")
para("Tổng số CVE duy nhất bằng số candidate cộng số bị loại. Những bản ghi thiếu điểm không được điền bằng 0, vì 0 là một giá trị hợp lệ và có ý nghĩa khác thiếu dữ liệu. Loại complete-case giúp ranking có cùng đầu vào cho các chính sách nhưng có thể tạo thiên lệch chọn mẫu.")
para("Ngày KEV được kiểm tra trước khi tạo nhãn. EPSS trùng ID và KEV trùng ID làm dừng chương trình thay vì chọn im lặng một dòng. Việc kiểm tra các trường dữ liệu ở cả bước chuẩn bị và bước đánh giá giúp phát hiện file dẫn xuất bị chỉnh sửa sai.")

section("6. EDA và mất cân bằng nhãn")
table(["Đặc điểm candidate", "Giá trị"], [["Số CVE", f"{audit['candidate_count']:,}"], ["Future KEV", str(audit["future_kev_count"])], ["Tỉ lệ positive", pct(audit["future_kev_count"]/audit["candidate_count"])], ["Historical KEV", str(audit["historical_kev_count"])], ["Cờ sửa sau cutoff", str(audit["modified_after_cutoff"])]] + [["CVSS "+k,str(v)] for k,v in sorted(audit["cvss_versions"].items())], [340,170])
para("Với chỉ 24 positive, mỗi CVE tìm thêm được làm Recall thay đổi khoảng 4,17 điểm phần trăm. Vì vậy khác biệt một hoặc hai CVE có thể trông lớn khi trình bày bằng tỉ lệ nhưng vẫn có bất định cao. Báo cáo hiển thị số hit cùng recall để tránh mất ngữ cảnh mẫu nhỏ.")
para("Nếu luôn dự đoán negative trên tập này, accuracy vẫn rất cao nhưng không giúp ưu tiên CVE cần xem xét. Bài dùng metric ranking và workload để đánh giá ngân sách xử lý. Tỉ lệ positive nhỏ cũng giải thích vì sao không lấy một giá trị Recall@10 bằng 0 làm bằng chứng rằng mọi thành phần đều vô dụng.")
para("Nhãn negative chỉ có nghĩa không quan sát thấy việc bổ sung vào KEV trong cửa sổ. Không được chuyển thành nhãn chưa từng bị khai thác. Số CVE ngoài hai feed năm 2025 và 2026 không có mặt trong cohort, dù có thể tồn tại trong EPSS hoặc KEV.")
para("Candidate pha trộn nhiều phiên bản CVSS. Chuẩn hóa về [0,1] chỉ chuẩn hóa thang số, không chứng minh các phiên bản có ý nghĩa hoàn toàn đồng nhất. Một nghiên cứu tiếp theo nên phân tầng theo phiên bản hoặc thống nhất nguồn điểm khi có đủ dữ liệu.")

section("7. Mô hình đe dọa và an toàn dữ liệu")
table(["Rủi ro", "Kiểm soát trong nguyên mẫu"], [["Thay file đầu vào", "SHA256 theo manifest, dừng khi không khớp"], ["Path traversal", "Đường dẫn phải nằm trong thư mục dự án"], ["CVE trùng/sai định dạng", "Xác thực ID, từ chối đầu vào"], ["Giá trị độc hại hoặc không hữu hạn", "Không eval, kiểm tra miền số"], ["Nhãn tương lai tác động score", "Hàm score chỉ đọc trường cho phép; có test đảo nhãn"], ["Ghi đè kết quả", "Mỗi run dùng thư mục mới, từ chối thư mục không rỗng"]], [190,320])
para("Ranh giới tin cậy gồm nguồn công khai và file cục bộ, dữ liệu và chương trình, đặc trưng tại cutoff và nhãn về sau. Hash giúp kiểm tra nhất quán, nhưng không thay thế việc xác minh nguồn và điều khoản sử dụng. Bản cấu hình và hash mã được giữ cùng run để phân biệt thay đổi số liệu với thay đổi triển khai.")
para("Luồng chính hoạt động offline. Không thực hiện quét port, kiểm tra khai thác hoặc tiếp xúc hạ tầng county. Các bảng demo chỉ chứa ID và số đã kiểm tra; không thực thi văn bản mô tả tự do từ nguồn. Metadata không ghi hostname, username, token hoặc biến môi trường.")
para("Các test âm bao gồm ID có dạng công thức, đường dẫn vượt thư mục, NaN/infinity, ngày ngoài cửa sổ, cờ nhị phân sai và dữ liệu nguồn bị sửa. Đây là kiểm thử dữ liệu trong phạm vi cho phép của môn học, không phải thử tấn công mục tiêu bên ngoài.")

section("8. Thiết kế thời gian và leakage")
table(["Mốc", "Vai trò"], [["17/06/2026 23:59:59.999999 UTC", "Giới hạn công bố CVE và historical KEV"], ["EPSS ngày 17/06/2026", "Đặc trưng exploitability"], ["18/06 đến 24/09/2026", "Cửa sổ future KEV"], ["NVD 24-25/09/2026", "Snapshot điểm severity hiện có"], ["11.331 bản ghi", "Có lastModified sau cutoff"], ["24/24 future KEV", "Nằm trong nhóm bị đánh dấu"]], [260,250])
para("Bài không huấn luyện mô hình, nên một split ngẫu nhiên train/test không giải quyết vấn đề chính. Ranh giới thời gian phải đặt giữa thông tin dùng để xếp hạng và thông tin dùng để đánh giá. EPSS tại cutoff và cờ historical KEV đã được tách rõ; CVSS lịch sử chưa có.")
para("lastModified sau cutoff có thể do thay đổi mô tả, tham chiếu, KEV hoặc một trường khác. Không thể suy ra mọi điểm CVSS ở nhóm này đều đã đổi. Ngược lại, chỉ ghi cờ cũng không đủ để chứng minh các điểm được dùng là điểm đã biết tại cutoff. Báo cáo gọi đây là nguy cơ look-ahead theo snapshot.")
para("Lọc 11.331 bản ghi bị cờ làm mất toàn bộ positive. Kết quả đó có giá trị như một chẩn đoán giới hạn dữ liệu, không tạo được một đánh giá sạch thay thế. Xuất trạng thái không đánh giá được giúp tránh nhầm với một mô hình có Recall bằng 0.")
para("Hướng khắc phục xác nhận là lấy NVD snapshot đúng cutoff hoặc lịch sử thay đổi CVSS. Nghiên cứu mới cũng nên tách nhiều cửa sổ thời gian. Tác vụ hiện tại không bịa lại điểm lịch sử hoặc thay nhãn để làm đẹp kết quả.")

section("9. Chính sách xếp hạng")
table(["Chính sách", "Công thức"], [["CVSS", "v"], ["CVSS_EPSS", "0,7v + 0,3p"], ["CVSS_EPSS_KEV", "0,5v + 0,3p + 0,2h"], ["CVSS_EPSS_70_30", "0,7v + 0,3p (đối chiếu nhánh sensitivity)"], ["CVSS_EPSS_50_50", "0,5v + 0,5p"], ["CVSS_EPSS_30_70", "0,3v + 0,7p"], ["CVSS_EPSS_625_375", "0,625v + 0,375p"], ["EPSS_ONLY", "p"], ["CVSS_X_EPSS", "v × e"]], [210,300])
para("Ký hiệu v = CVSS/10, p = EPSS percentile, e = xác suất EPSS, h = historical KEV. Điểm tuyến tính là quy tắc thử nghiệm, không phải xác suất đã hiệu chỉnh. Không cộng trực tiếp CVSS thang 10 với EPSS thang 1 nếu chưa nêu quy tắc chuẩn hóa.")
para("Thứ tự giảm dần theo score; nếu bằng điểm thì dùng số nguyên từ 16 ký tự đầu SHA256(seed_CVE), tiếp theo là ID để có thứ tự toàn phần. Phá hòa không đọc future_kev. Một bài test đảo nhãn và ngày KEV sau khi chuẩn bị để xác nhận chúng không tác động trực tiếp vào hàm score.")
para("CVSS_EPSS và CVSS_EPSS_70_30 cố ý trùng chính sách để đối chiếu nhánh đánh giá chính và nhánh sensitivity. Không coi đó là hai phương pháp độc lập. Không chọn riêng một trọng số tốt nhất rồi bỏ các cấu hình khác khỏi báo cáo.")

section("10. Metric và ví dụ tính tay")
para("Recall@K = tổng nhãn dương trong top K chia tổng nhãn dương toàn cohort. nDCG giảm trọng số các hit nằm thấp bằng log2 của vị trí cộng một. Mẫu số IDCG dựa trên tổng positive thật của cohort và K; không tính từ số positive mà chính phương pháp tìm được.")
table(["Nội dung", "Ví dụ nhãn [0, 1, 0, 1], K=2"], [["Tổng positive", "2"], ["Số positive trong top 2", "1"], ["Recall@2", "1/2 = 0,5"], ["DCG@2", "1/log2(3)"], ["IDCG@2", "1 + 1/log2(3)"], ["nDCG@2", "Khoảng 0,3869"], ["Workload đạt 50% recall", "Vị trí 2"]], [210,300])
para("Với 24 positive, workload50 là vị trí tìm được positive thứ 12. Nếu chỉ có 3 positive, cần ceil(1,5)=2 positive, không làm tròn xuống. Metric này được tính trên toàn bộ thứ tự chứ không chỉ top 100.")
para("Workload là số mục phải xem xét dưới giả định chi phí mỗi CVE như nhau. Nó không đo số lệnh vá, thời gian dừng hệ thống, số máy bị ảnh hưởng hoặc hiệu quả kinh tế. So sánh workload chỉ có ý nghĩa trong cùng cohort và cùng mục tiêu recall.")
para("Cohort không có positive không có mẫu số recall hoặc IDCG hợp lệ. Hàm metric trả trạng thái không có nhãn dương và giá trị không xác định; pipeline xuất chẩn đoán cohort rồi bỏ qua phép so sánh định lượng cho cohort đó.")

section("11. Ma trận thực nghiệm")
table(["Chiều", "Cấu hình"], [["Chính sách", "9 tên chính sách, trong đó 70:30 có một nhánh đối chiếu trùng"], ["Seed", "42, 123, 2026"], ["Ngân sách K", "10, 25, 50, 100"], ["Cohort chính", "all_candidates"], ["Cohort bổ sung", "unknown_at_cutoff"], ["Chẩn đoán thời gian", "not_modified_after_cutoff"], ["Đầu ra", "Metric từng seed, top K, rank positive, CI, kiểm định, timing"]], [180,330])
para("Hai cohort đánh giá được có 54 lượt xếp hạng. Với bốn K, pipeline lưu 216 dòng metric và 54 dòng workload. Cohort thứ ba giữ lại để chẩn đoán; do không còn positive, không sinh metric giả định bằng 0.")
para("Ba seed chỉ khảo sát phá hòa. Khi các điểm đều khác nhau ở vị trí quan tâm, các run có thể giống hệt nhau. Độ lệch chuẩn bằng 0 qua seed không đồng nghĩa phương pháp không có bất định về dữ liệu, thời gian hoặc khả năng khái quát.")
para("Pipeline giữ mọi cấu hình trong file config.used.json, thời gian mỗi bước và mỗi lần xếp hạng, hash nguồn và artifact. Thư mục run mới phải rỗng. Quy tắc này tránh kết quả cũ còn sót bị ghép nhầm với một lần chạy mới.")
para("Một tiêu chí nghiên cứu xác nhận có thể là Recall@100 cao hơn baseline đồng thời workload50 thấp hơn, nhưng trong bản hiện tại đây chỉ là tiêu chí diễn giải hậu nghiệm. Không có mô hình nào được huấn luyện, không có cross-validation và không có tối ưu siêu tham số tự động.")

section("12. Kết quả so sánh chính")
table(["Chính sách", "K", "Recall", "nDCG", "Hit TB"], [[short[r["policy"]], r["k"], pct(r["recall_mean"]), f(r["ndcg_mean"]), f"{float(r['hits_mean']):.2f}"] for r in main if r["policy"] in main_names], [205,35,85,85,100])
para("Nguồn: summary.csv, cohort all_candidates, trung bình của ba seed. CVSS+EPSS tìm được 3/24 future KEV trong top 100 ở mỗi seed, trong khi CVSS tìm trung bình 1,33/24. Giá trị trung bình không nguyên là do số hit thay đổi theo cách phá hòa.")
para("Chính sách có historical KEV không tìm được future KEV trong top 100 ở cả ba seed. Điều này phản ánh mục tiêu đang chấm coverage KEV mới, trong khi điểm thưởng h đẩy KEV cũ lên đầu. Không thể từ đây kết luận bỏ ưu tiên lỗ hổng đã biết bị khai thác trong quy trình vận hành thực tế.")
para("Các số liệu tái tính từ dữ liệu gốc khớp 12 dòng tổng hợp ban đầu trong sai số 1e-12. Đối chiếu được lưu ở legacy_comparison.csv. So khớp này xác nhận tính nhất quán triển khai, không giải quyết giới hạn CVSS lịch sử.")

section("13. Patch workload")
table(["Chính sách", "Workload50", "Tỉ lệ candidate"], [[short[name], f"{mean_work(name):,.1f}", pct(mean_work(name)/audit["candidate_count"])] for name in short], [270,120,120])
reduction = 1-mean_work("CVSS_EPSS")/mean_work("CVSS")
para(f"Với chính sách CVSS+EPSS 70:30, workload trung bình giảm {100*reduction:.2f}% so với CVSS trên cohort tất cả ứng viên. Đây là mức giảm số CVE phải xem xét theo thứ tự đã mô phỏng; không diễn giải thành mức giảm tương ứng của chi phí nhân sự hoặc downtime.")
para("Workload50 nhìn sâu hơn top 100 nên cho biết bao xa mới thu được một nửa positive. Một chính sách có Recall@100 tốt hơn vẫn có thể có vùng thứ hạng sâu kém hơn. Vì vậy cần đọc đồng thời recall ở nhiều K và workload.")
para("Thực nghiệm chưa có inventory tài sản, phiên bản phần mềm cài đặt hay lịch bảo trì. Một CVE có thể liên quan nhiều máy hoặc không liên quan tổ chức nào trong phạm vi cụ thể. Trước khi triển khai, cần nối CVE với asset và đưa chi phí xử lý thật vào quyết định.")

section("14. Trọng số và biến thể tích")
table(["Chính sách", "Recall@100", "nDCG@100"], [[short[r["policy"]], pct(r["recall_mean"]), f(r["ndcg_mean"])] for r in main if r["k"]=="100"], [300,105,105])
para("Các trọng số 70:30, 50:50 và 30:70 không nhất thiết làm tăng số hit theo một hướng đơn điệu. Hai danh sách cùng số hit có thể đặt những hit đó ở vị trí khác nhau và có nDCG khác. Bảng này giữ tất cả cấu hình thay vì chỉ chọn dòng cao nhất.")
para("EPSS_ONLY kiểm tra liệu điểm severity còn bổ sung giá trị trong tập này hay không. CVSS_X_EPSS dùng xác suất thật thay cho percentile và phép nhân thay cho tổng. Đây là một kiểm tra khác về dạng kết hợp, không phải bằng chứng rằng công thức nào luôn tốt hơn ngoài mẫu.")
para("Ablation 62,5:37,5 giữ tỉ lệ CVSS:EPSS bằng 5:3 của phương án có KEV. Nhờ đó khi bỏ phần thưởng KEV, hai thành phần còn lại chỉ được nhân cùng một hệ số. Đây là phép so sánh có kiểm soát hơn cặp 70:30 với 50:30:20, vốn đồng thời đổi tỉ lệ CVSS và EPSS.")

section("15. Cohort chưa có KEV tại cutoff")
table(["Chính sách", "Recall@100", "nDCG@100"], [[short[r["policy"]], pct(r["recall_mean"]), f(r["ndcg_mean"])] for r in summary if r["cohort"]=="unknown_at_cutoff" and r["k"]=="100"], [300,105,105])
para("Cohort này loại 254 CVE đã có trong KEV tại cutoff. Số ứng viên còn lại là 68.032, trong khi số future KEV vẫn là 24. Đây là hàng đợi nghiên cứu phát hiện các CVE có thể được thêm vào KEV tiếp theo, không phải toàn bộ công việc vá.")
para("Khi h=0 với mọi candidate, chính sách 50:30:20 không còn nhận điểm từ KEV. Điểm của nó tỉ lệ với 62,5:37,5, nên thứ tự tương ứng trong bộ dữ liệu này trùng nhau. Kết quả giúp phân biệt ảnh hưởng của quần thể ứng viên với ảnh hưởng của công thức.")
para("Việc loại historical KEV là thiết kế đánh giá cho câu hỏi dự báo KEV mới. Trong thực tế, các mục historical KEV vẫn cần một luồng xử lý riêng. Kết quả không cấp phép bỏ qua chúng hoặc hạ ưu tiên một hệ thống đang có dấu hiệu khai thác.")

section("16. Bất định và kiểm định")
table(["Chính sách", "Seed", "Recall@100", "Wilson 95%"], [[short[r["policy"]], r["seed"], pct(r["estimate"]), pct(r["low_95"])+" đến "+pct(r["high_95"])] for r in intervals if r["cohort"]=="all_candidates" and r["policy"] in main_names and r["k"]=="100"], [185,55,90,180])
min_p = min(float(r["p_holm_all_comparisons"]) for r in tests)
para(f"Kiểm định McNemar chính xác so sánh hai danh sách trên cùng các CVE positive bằng số hit bất đồng. Pipeline có {len(tests)} phép so sánh và hiệu chỉnh Holm trên cả họ. Giá trị p hiệu chỉnh nhỏ nhất là {min_p:.4f}. Không gộp seed để tăng cỡ mẫu giả tạo.")
para("Khoảng Wilson mô tả bất định theo giả định CVE độc lập. CVE cùng sản phẩm hoặc cùng chiến dịch có thể phụ thuộc, nên khoảng này không bao phủ mọi nguồn bất định. Khoảng tin cậy không xử lý được look-ahead của CVSS hoặc thiên lệch của catalog KEV.")
para("Kiểm định hiện tại chỉ xét coverage nhị phân tại K. Nó không kiểm định trực tiếp chênh lệch nDCG hay workload. Các phân tích là thăm dò sau khi nhìn kết quả; cần một tập thời gian độc lập để đưa ra kết luận xác nhận mạnh hơn.")

section("17. Phân tích lỗi theo CVE")
by_cve = {}
for row in positive:
    if row["cohort"]=="all_candidates" and row["seed"]=="42" and row["policy"] in main_names:
        by_cve.setdefault(row["cve"], {})[row["policy"]] = int(row["rank"])
table(["CVE", "CVSS", "+EPSS", "+EPSS+KEV"], [[cve, v["CVSS"],v["CVSS_EPSS"],v["CVSS_EPSS_KEV"]] for cve,v in sorted(by_cve.items())], [240,85,85,100])
para("Nguồn: positive_ranks.csv, seed 42, tất cả candidate. Rank nhỏ hơn nghĩa là đứng gần đầu hơn. File gốc giữ đủ cả ba seed để tránh chỉ nhìn một ví dụ. CVE không lọt top 100 là miss theo ngân sách này, không nhất thiết miss ở workload sâu hơn.")

section("18. Kiểm thử và chi phí tính toán")
table(["Bước", "Thời gian giây"], [[r["name"],f"{r['seconds']:.3f}"] for r in meta["stages"]]+[["Tổng pipeline",f"{meta['elapsed_seconds']:.3f}"]], [330,180])
para(f"Môi trường: {meta['os']}. CPU: {meta['processor']}; {meta['logical_cpus']} CPU logic. Python: {meta['python'].splitlines()[0]}. Peak working set của tiến trình pipeline: {meta['peak_process_memory_bytes']/1024**3:.2f} GiB. Số này không bao gồm tiến trình con chạy unittest và không phải bộ nhớ GPU.")
para("Bộ 18 test bao gồm công thức nDCG tính tay, recall, workload làm tròn, không có positive, Wilson, kiểm định cặp, ID trùng/sai, nhãn sai, normalization, NaN/infinity, đường dẫn vượt thư mục, checksum bị sửa, phá hòa ổn định, không dùng nhãn trong score, công thức tích và luồng tích hợp từ raw giả lập đến artifact.")
para("Đọc JSON NVD toàn feed là thành phần tốn bộ nhớ. Sắp xếp một chính sách có độ phức tạp xấp xỉ O(N log N); lặp theo chính sách và seed làm tăng thời gian. Đây là đo đạc trên một máy trong một run, không phải benchmark đa máy. Timing từng ranking được lưu riêng để người đọc tự phân tích.")
para("Bộ kiểm thử và đối chiếu số liệu chứng minh các hành vi đã kiểm tra, không bao phủ mọi định dạng nguồn hoặc trường hợp tấn công. Muốn mở rộng quy mô, có thể đọc JSON dạng streaming hoặc chuyển bước chuẩn bị sang cơ sở dữ liệu, nhưng phải giữ quy tắc lọc và thứ tự CVE để so sánh công bằng.")

section("19. Giới hạn và khả năng khái quát")
table(["Giới hạn", "Ảnh hưởng đến kết luận"], [["Thiếu CVSS lịch sử", "Không xác nhận đánh giá point-in-time sạch"], ["Chỉ 24 positive", "Khoảng bất định rộng, khác biệt vài CVE đáng kể"], ["KEV là catalog quan sát", "Negative không đồng nghĩa không khai thác"], ["Chỉ feed 2025-2026", "Không đại diện mọi CVE lịch sử"], ["Trộn phiên bản/provider CVSS", "Thang số chung không đảm bảo cùng ý nghĩa"], ["Chọn complete-case", "Có thể loại có hệ thống CVE thiếu điểm"], ["Trọng số hậu nghiệm", "Chưa kiểm chứng ngoài mẫu"], ["Chi phí mỗi CVE đồng nhất", "Workload chưa bằng chi phí vá thật"]], [210,300])
para("Không có phương pháp sửa mã nào tự tạo được dữ liệu lịch sử không tồn tại trong bộ bài. Do đó bản hoàn thiện tập trung vào khả năng tái lập, mô tả trung thực và các kiểm tra có thể thực hiện. Các giới hạn dữ liệu phải đi cùng mọi phát biểu về hiệu quả.")
para("Nghiên cứu tiếp theo nên thu thập NVD tại cutoff trước khi quan sát nhãn mới, chia nhiều cửa sổ thời gian và có dữ liệu asset thật trong phạm vi được phép. Có thể phân tầng theo vendor, phiên bản CVSS và nhóm sản phẩm để kiểm tra sự phụ thuộc giữa CVE.")
para("Không sử dụng mức cải thiện trong cohort chưa có KEV để suy ra hiệu quả trên cohort khác. Mỗi phép so sánh phải giữ cùng candidate, cùng nhãn, cùng ngân sách và cùng quy tắc phá hòa. Khi một trong những điều kiện này đổi, phải trình bày như một thí nghiệm riêng.")

section("20. Tái lập và demo")
table(["Thao tác", "Lệnh tại thư mục DT137"], [["Kiểm thử", "python -X utf8 -m unittest discover -s tests -v"], ["Chạy từ raw", "python -X utf8 src/run_pipeline.py"], ["Demo", "python -X utf8 src/demo.py --top 10"], ["Xem kết quả", "experiments/final_run/summary.csv"], ["Xem log test", "experiments/final_run/tests.log"], ["Xem nguồn và checksum", "data_manifest.csv và input_manifest.csv"]], [140,370])
para("Luồng chính chỉ cần Python 3.12 và các snapshot cục bộ. Mỗi lần chạy tạo thư mục mới dưới experiments và in đường dẫn. README giải thích cách cài môi trường, ý nghĩa các artifact và cách nhận biết run thất bại. Chương trình không thay đổi dữ liệu gốc.")
para("Năm file src có vai trò tách biệt: core xác thực và tính metric; prepare_data tạo candidate; evaluate chạy ma trận; run_pipeline điều phối và ghi log; demo đọc ranking. Mã cũ, các snapshot EPSS không dùng và dữ liệu trung gian đã được nén dự phòng trong archive, không nằm trong luồng chạy chính.")
para("Kịch bản demo bốn phút nằm trong docs/DEMO.md. Có thể mở cấu hình, trình diễn top 10, đọc bảng chính, chỉ giới hạn leakage rồi chạy test. Slide kèm theo phục vụ trình bày ngắn. Bản video không được giả lập là đã ghi; người nộp có thể thuyết trình trực tiếp hoặc tự ghi theo yêu cầu giảng viên.")
para("Trước khi nộp, người làm bài bổ sung tên, mã sinh viên, lớp và thông tin giảng viên nếu mẫu môn học yêu cầu. Các nguồn dữ liệu không được đưa lên dịch vụ công cộng trong tác vụ hoàn thiện này. Điều khoản phân phối lại còn cần kiểm tra được nêu trong tài liệu nguồn.")

section("21. Kết luận và tài liệu tham khảo")
para("Nguyên mẫu đã thực hiện xếp hạng CVE từ ba nguồn, có baseline, các biến thể có kiểm soát, ba seed và bộ metric phù hợp với bài toán ưu tiên. Kết quả 70:30 cải thiện coverage và workload theo mô tả trên cohort chính. Thưởng historical KEV gây cạnh tranh vị trí với future KEV, nên mục tiêu vận hành và mục tiêu đánh giá cần được tách rõ.")
para("Bằng chứng hiện có chưa đủ để kết luận một chính sách luôn tốt nhất hoặc đã khử rò rỉ thời gian. Giá trị của bài nằm ở pipeline có thể kiểm tra, bảng kết quả đầy đủ và phân tích giới hạn có căn cứ. Bước tiếp theo quan trọng nhất là một nghiên cứu xác nhận với CVSS đúng thời điểm và một cửa sổ nhãn độc lập.")
sub("Nguồn chính")
para("[1] Harry, C., Sivan-Sevilla, I., McDermott, M. (2025). Measuring the size and severity of the integrated cyber attack surface across US county governments. Journal of Cybersecurity 11(1), tyae032. https://doi.org/10.1093/cybsec/tyae032")
para("[2] NIST National Vulnerability Database. Data feeds. https://nvd.nist.gov/vuln/data-feeds . Các file NVD đi kèm được kiểm tra bằng data_manifest.csv.")
para("[3] FIRST. EPSS Get the Data. https://www.first.org/epss/data . Snapshot thực nghiệm: 17/06/2026, metadata giữ trong data_audit.json.")
para("[4] CISA. Known Exploited Vulnerabilities data repository. https://github.com/cisagov/kev-data . Giấy phép CC0 theo README/ LICENSE của kho.")
para("[5] Nguồn số liệu của báo cáo: các CSV trong experiments/final_run; cấu hình trong config.used.json; phép tính trong src/core.py và src/evaluate.py. Khoảng Wilson và McNemar chính xác được nêu công thức/phạm vi áp dụng trong docs/PROTOCOL.md và có test tính tay.")


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Arial",8)
    canvas.setFillColor(colors.HexColor("#5e7180"))
    canvas.drawString(42,27,"DT137  |  Ưu tiên CVE  |  Báo cáo thực nghiệm")
    canvas.drawRightString(A4[0]-42,27,str(doc.page))
    canvas.restoreState()


document = SimpleDocTemplate(str(OUT/"Bao_cao_DT137.pdf"), pagesize=A4, rightMargin=42, leftMargin=42, topMargin=42, bottomMargin=46, title="DT137 - Ưu tiên CVE bằng CVSS, EPSS và CISA KEV", author="")
document.build(story, onFirstPage=footer, onLaterPages=footer)
(OUT/"Bao_cao_DT137.md").write_text("# Báo cáo DT137\n"+"\n".join(markdown), encoding="utf-8")
from pypdf import PdfReader
reader = PdfReader(OUT/"Bao_cao_DT137.pdf")
print("Report pages:",len(reader.pages),"planned sections:",page_count)
if len(reader.pages) != page_count:
    raise RuntimeError("Unexpected page overflow; inspect layout before delivery")
print("Saved",OUT/"Bao_cao_DT137.pdf")
