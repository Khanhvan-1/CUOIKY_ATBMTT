from __future__ import annotations

import json
import os
from pathlib import Path

import pandas as pd
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches as DInches, Pt as DPt, RGBColor as DRGB
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE, MSO_SHAPE_TYPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt


ROOT = Path(r"D:\ATHTTT\GK\DT137")
TEMPLATE = Path(r"D:\ATHTTT\GK\_ban_cu_20261215\DT137.pptx")
OUT = ROOT / "output"
RUN = ROOT / "experiments" / "final_20261215T025832Z"
CROSS = ROOT / "experiments" / "cross_dataset_20261215T031003Z"
ARTICLE_IMAGE = OUT / "slide_figs" / "paper_tyae032_page1.png"
PPT_OUT = OUT / "Thuyet_trinh_cuoi_ky_DT137_final.pptx"
DOC_OUT = OUT / "Loi_thuyet_trinh_DT137.docx"
SPLIT_DIR = OUT / "data_splits"

GREEN = RGBColor(22, 38, 29)
MID_GREEN = RGBColor(54, 78, 64)
GOLD = RGBColor(167, 123, 43)
LIGHT = RGBColor(246, 246, 243)
PALE = RGBColor(239, 242, 239)
LINE = RGBColor(214, 216, 211)
WHITE = RGBColor(255, 255, 255)
TEXT = RGBColor(35, 47, 40)
MUTED = RGBColor(91, 103, 96)


def shape_text(shape, value, size=14, color=TEXT, bold=None, font="Arial", align=None):
    shape.text = value
    tf = shape.text_frame
    tf.word_wrap = True
    for para in tf.paragraphs:
        if align is not None:
            para.alignment = align
        for run in para.runs:
            run.font.name = font
            run.font.size = Pt(size)
            run.font.color.rgb = color
            if bold is not None:
                run.font.bold = bold


def remove_shape(shape):
    el = shape._element
    el.getparent().remove(el)


def set_cell(cell, value, header=False, size=11, color=TEXT, bold=False):
    cell.text = str(value)
    cell.margin_left = Inches(0.08)
    cell.margin_right = Inches(0.06)
    cell.margin_top = Inches(0.025)
    cell.margin_bottom = Inches(0.025)
    cell.fill.solid()
    cell.fill.fore_color.rgb = PALE if header else WHITE
    for p in cell.text_frame.paragraphs:
        p.alignment = PP_ALIGN.LEFT
        p.vertical_anchor = MSO_ANCHOR.MIDDLE
        for r in p.runs:
            r.font.name = "Arial"
            r.font.size = Pt(size)
            r.font.bold = bold or header
            r.font.color.rgb = color


def add_table(slide, rows, headers, x, y, widths, row_h, font_size=11):
    table_shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(sum(widths)), Inches(row_h * (len(rows) + 1)))
    table = table_shape.table
    for j, width in enumerate(widths):
        table.columns[j].width = Inches(width)
    for j, h in enumerate(headers):
        set_cell(table.cell(0, j), h, header=True, size=font_size)
    for i, row in enumerate(rows, 1):
        for j, value in enumerate(row):
            set_cell(table.cell(i, j), value, size=font_size, bold=(j == 0))
    for r in table.rows:
        r.height = Inches(row_h)
    return table_shape


def add_card(slide, x, y, w, h, title, body, title_size=12, body_size=11, fill=PALE):
    box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    box.fill.solid()
    box.fill.fore_color.rgb = fill
    box.line.color.rgb = LINE
    box.line.width = Pt(0.8)
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.margin_left = Inches(0.12)
    tf.margin_right = Inches(0.12)
    tf.margin_top = Inches(0.1)
    tf.margin_bottom = Inches(0.08)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = title
    r.font.name = "Arial"
    r.font.size = Pt(title_size)
    r.font.bold = True
    r.font.color.rgb = GREEN
    p2 = tf.add_paragraph()
    p2.alignment = PP_ALIGN.CENTER
    p2.space_before = Pt(4)
    r2 = p2.add_run()
    r2.text = body
    r2.font.name = "Arial"
    r2.font.size = Pt(body_size)
    r2.font.color.rgb = TEXT
    return box


def add_text(slide, text, x, y, w, h, size=10, color=TEXT, bold=False, align=PP_ALIGN.CENTER, font="Arial"):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.02)
    tf.margin_right = Inches(0.02)
    tf.margin_top = Inches(0.01)
    tf.margin_bottom = Inches(0.01)
    p = tf.paragraphs[0]
    p.alignment = align
    for line_i, line in enumerate(text.split("\n")):
        if line_i:
            p = tf.add_paragraph()
            p.alignment = align
        r = p.add_run()
        r.text = line
        r.font.name = font
        r.font.size = Pt(size)
        r.font.color.rgb = color
        r.font.bold = bold
    return box


def export_splits():
    SPLIT_DIR.mkdir(parents=True, exist_ok=True)
    panel = pd.read_csv(RUN / "dataset" / "panel.csv.gz", low_memory=False)
    panel["cutoff"] = panel["cutoff"].astype(str)
    panel["label_90"] = pd.to_numeric(panel["label_90"], errors="coerce")
    panel["kev_before"] = pd.to_numeric(panel["kev_before"], errors="coerce")
    panel = panel[(panel["panel"] == "pit") & (panel["kev_before"] == 0) & panel["label_90"].notna()].copy()
    ranges = {
        "train": ("2025-02-01", "2025-10-01"),
        "validation": ("2026-01-01", "2026-03-01"),
        "test": ("2026-06-01", "2026-09-01"),
    }
    manifest = []
    for name, (first, last) in ranges.items():
        part = panel[panel["cutoff"].between(first, last)].copy()
        part["y"] = part["label_90"].astype("int8")
        file = SPLIT_DIR / f"{name}.csv.gz"
        part.to_csv(file, index=False, compression="gzip")
        manifest.append({
            "split": name,
            "file": file.name,
            "first_cutoff": first,
            "last_cutoff": last,
            "rows": len(part),
            "positive_rows": int(part["y"].sum()),
            "unique_cves": int(part["cve"].nunique()),
            "unique_positive_cves": int(part.loc[part["y"] == 1, "cve"].nunique()),
        })
    pd.DataFrame(manifest).to_csv(SPLIT_DIR / "manifest.csv", index=False)
    note = (
        "Ba tep du lieu theo thoi gian, tach tu panel PIT va cung phan tich trong bao cao.\n"
        "Nhãn y=1 khi CVE vào CISA KEV trong 90 ngày sau cutoff; loại CVE đã ở KEV tại cutoff.\n"
        "Train: dùng để huấn luyện; Validation: chọn siêu tham số/ngưỡng; Test: chỉ dùng báo cáo cuối.\n"
        "Dữ liệu train xuất đủ cohort; pipeline lấy mẫu 20% nhãn âm khi huấn luyện.\n"
        "Các tháng 11-12/2025 và 04-05/2026 là khoảng embargo để tránh chồng lấn nhãn.\n"
        "Các con số chính thức nằm trong manifest.csv.\n"
    )
    (SPLIT_DIR / "README.txt").write_text(note, encoding="utf-8")


def simplify_cards(prs):
    dark_hex = {"16261D", "22362A"}
    dark_boxes = []
    for si, slide in enumerate(prs.slides, 1):
        for sh in slide.shapes:
            if sh.shape_type == MSO_SHAPE_TYPE.AUTO_SHAPE:
                try:
                    rgb = str(sh.fill.fore_color.rgb).upper() if sh.fill.type else ""
                except Exception:
                    rgb = ""
                if rgb in dark_hex:
                    dark_boxes.append((si, sh.left, sh.top, sh.left + sh.width, sh.top + sh.height))
                    sh.fill.solid()
                    sh.fill.fore_color.rgb = PALE
                    sh.line.color.rgb = LINE
                    sh.line.width = Pt(0.8)
        for sh in slide.shapes:
            if not getattr(sh, "has_text_frame", False) or not sh.text.strip():
                continue
            cx, cy = sh.left + sh.width / 2, sh.top + sh.height / 2
            if any(si == prs.slides.index(slide) + 1 and x1 <= cx <= x2 and y1 <= cy <= y2 for si, x1, y1, x2, y2 in dark_boxes):
                for p in sh.text_frame.paragraphs:
                    for run in p.runs:
                        run.font.color.rgb = TEXT
    for slide in prs.slides:
        for sh in slide.shapes:
            if not getattr(sh, "has_table", False):
                continue
            tbl = sh.table
            for r, row in enumerate(tbl.rows):
                for cell in row.cells:
                    cell.fill.solid()
                    cell.fill.fore_color.rgb = PALE if r == 0 else WHITE
                    for para in cell.text_frame.paragraphs:
                        for run in para.runs:
                            run.font.color.rgb = TEXT
                            run.font.bold = (r == 0)


def build_ppt():
    prs = Presentation(str(TEMPLATE))
    simplify_cards(prs)

    # Correct identity and keep this exact deck as the layout source.
    s1 = prs.slides[0]
    for sh in s1.shapes:
        if getattr(sh, "has_text_frame", False) and "1150080021" in sh.text:
            shape_text(sh, sh.text.replace("1150080021", "11500080021"), size=14, color=RGBColor(0, 42, 99), bold=True, align=PP_ALIGN.LEFT)

    # Remove the misleading <1% callout from the context slide.
    s3 = prs.slides[2]
    for sh in list(s3.shapes):
        if getattr(sh, "has_text_frame", False) and sh.text.strip() == "< 1%":
            remove_shape(sh)
        elif getattr(sh, "has_text_frame", False) and sh.text.strip().startswith("CVE mỗi năm bị đưa vào"):
            shape_text(sh, "CISA KEV liệt kê các lỗ hổng đã bị khai thác thật.", 17, GREEN, True)
            sh.top = Inches(2.8)
            sh.height = Inches(0.75)
        elif getattr(sh, "has_text_frame", False) and sh.text.strip().startswith("2026: 63.170"):
            shape_text(sh, "Theo mốc cập nhật ghi dưới biểu đồ: 63.170 CVE được công bố, 330 CVE vào CISA KEV.\nBiểu đồ bên cạnh cho thấy số liệu theo từng năm.", 14, TEXT)
            sh.top = Inches(3.75)
            sh.height = Inches(1.55)

    # Original paper page and clear paper-to-project relationship.
    s4 = prs.slides[3]
    shape_text(s4.shapes[1], "Bài báo gốc đo rủi ro county; đề tài xếp hạng CVE theo thời gian", 25, GREEN, True)
    shape_text(s4.shapes[2], "Harry, Sivan-Sevilla & McDermott, Journal of Cybersecurity (2025) • DOI 10.1093/cybsec/tyae032", 12, MUTED)
    shape_text(s4.shapes[5], "NGHIÊN CỨU GỐC", 12, MUTED, True)
    shape_text(s4.shapes[6], "Harry et al. (2025)", 16, GREEN, True)
    shape_text(s4.shapes[7], "Đo bề mặt tấn công của 42.735 thiết bị tại 3.095 county.\n\nRủi ro cấp county: trung bình CVSS × EPSS = 0,586.\n\nHạn chế: ghép CVE được khoảng 32% county; chụp dữ liệu một lần, không xác nhận lỗ hổng đã bị khai thác hoặc đã vá thật.", 13, TEXT)
    s4.shapes[7].left = Inches(2.55)
    s4.shapes[7].top = Inches(3.05)
    s4.shapes[7].width = Inches(3.65)
    s4.shapes[7].height = Inches(1.95)
    if ARTICLE_IMAGE.exists():
        s4.shapes.add_picture(str(ARTICLE_IMAGE), Inches(0.92), Inches(3.02), width=Inches(1.4), height=Inches(1.98))
        add_text(s4, "Ảnh trang đầu bài báo", 0.9, 5.0, 1.45, 0.18, 8, MUTED)
    shape_text(s4.shapes[8], "ĐỀ TÀI CUỐI KỲ", 12, GOLD, True)
    shape_text(s4.shapes[9], "Ưu tiên vá lỗ hổng CVE", 16, GREEN, True)
    shape_text(s4.shapes[10], "Kế thừa CVSS và EPSS, thêm dữ liệu đúng tại từng mốc T.\n\nNhãn: CVE được thêm vào CISA KEV trong 90 ngày sau T.\n\n17 đặc trưng → HistGradientBoosting (PITRank-GBM) → xếp hạng ưu tiên vá; đánh giá bằng dữ liệu theo thời gian và SHAP.", 13, TEXT)

    # Replace the decorative KPI cards with one direct table for the three real data files.
    s5 = prs.slides[4]
    for sh in list(s5.shapes):
        if sh.top > Inches(1.6):
            remove_shape(sh)
    shape_text(s5.shapes[2], "Nguồn: NVD/CVSS, FIRST EPSS, CISA KEV và dữ liệu exploit công khai. Nhãn dự đoán: vào KEV trong 90 ngày sau mốc.", 13, MUTED)
    split_table = [
        ["train.csv.gz", "02–10/2025", "177.289", "86 / 52 CVE", "Huấn luyện mô hình"],
        ["validation.csv.gz", "01–03/2026", "157.240", "75 / 41 CVE", "Chọn tham số"],
        ["test.csv.gz", "06–09/2026", "358.813", "92 / 54 CVE", "Báo cáo kết quả cuối"],
    ]
    add_table(s5, split_table, ["Tệp dữ liệu", "Các mốc", "Số dòng", "Nhãn dương / CVE riêng", "Mục đích"], 0.82, 2.1, [2.45, 1.75, 1.65, 2.3, 3.45], 0.72, 12)
    add_text(s5, "Nhãn dương là số lượt CVE tại các mốc; CVE có thể xuất hiện ở nhiều mốc. Giữa các tập có 2 tháng embargo.", 0.86, 5.15, 11.5, 0.4, 11, MUTED, align=PP_ALIGN.LEFT)
    add_text(s5, "Train dùng để fit; validation chọn cấu hình; test được giữ riêng để đánh giá. Tệp gốc đã xuất trong output/data_splits/.", 0.86, 5.62, 11.5, 0.4, 11, MUTED, align=PP_ALIGN.LEFT)

    # Replace the confusing artwork with an editable, left-to-right model diagram.
    s6 = prs.slides[5]
    for sh in list(s6.shapes):
        if sh.shape_type == MSO_SHAPE_TYPE.PICTURE or (getattr(sh, "has_text_frame", False) and sh.text.startswith("Hình: Kiến trúc")):
            remove_shape(sh)
    shape_text(s6.shapes[1], "Từ dữ liệu tại T đến danh sách CVE ưu tiên vá", 24, GREEN, True)
    for sh in list(s6.shapes):
        if sh.left > Inches(9.9):
            remove_shape(sh)
    s6.shapes[3].width = Inches(12.0)
    add_card(s6, 0.9, 1.98, 2.35, 1.48, "1 · DỮ LIỆU TẠI T", "NVD / CVSS lịch sử\nEPSS snapshot\nKEV + exploit trước T", 12, 10)
    add_text(s6, "→", 3.28, 2.45, 0.34, 0.5, 20, GOLD, True)
    add_card(s6, 3.64, 1.98, 2.35, 1.48, "2 · 17 ĐẶC TRƯNG", "CVSS: 8\nEPSS: 3\nExploit: 3 · Metadata: 3", 12, 10)
    add_text(s6, "→", 6.02, 2.45, 0.34, 0.5, 20, GOLD, True)
    add_card(s6, 6.38, 1.98, 2.52, 1.48, "3 · PITRANK-GBM", "HistGradientBoosting\n10 seed ensemble\nchọn cấu hình trên validation", 12, 10)
    add_text(s6, "→", 8.93, 2.45, 0.34, 0.5, 20, GOLD, True)
    add_card(s6, 9.3, 1.98, 2.85, 1.48, "4 · ƯU TIÊN VÁ", "P(KEV trong 90 ngày)\nXếp điểm giảm dần\nTop 1% · 5% · 10%", 12, 10)
    add_text(s6, "Nhãn kiểm tra: CVE vào CISA KEV trong 90 ngày sau mốc T", 1.0, 3.63, 11.25, 0.26, 11, MUTED, True)
    add_card(s6, 1.05, 4.08, 3.05, 1.13, "TRAIN · 2025", "177.289 dòng · 86 lượt dương\n52 CVE riêng", 12, 10)
    add_text(s6, "→", 4.12, 4.36, 0.34, 0.45, 19, GOLD, True)
    add_card(s6, 4.5, 4.08, 3.05, 1.13, "VALIDATION · 01–03/2026", "157.240 dòng · 75 lượt dương\n41 CVE riêng", 11, 10)
    add_text(s6, "→", 7.58, 4.36, 0.34, 0.45, 19, GOLD, True)
    add_card(s6, 7.95, 4.08, 3.05, 1.13, "TEST · 06–09/2026", "358.813 dòng · 92 lượt dương\n54 CVE riêng", 12, 10)
    add_text(s6, "45/45 kiểm thử đạt · 20 mốc · CVSS lịch sử dựng lại khớp 99,57% · 2 tháng embargo giữa các tập", 1.0, 5.48, 11.25, 0.43, 10, MUTED)

    # Actual model comparison table, replacing all KPI cards with one full-width table.
    s7 = prs.slides[6]
    for sh in list(s7.shapes):
        if sh.top > Inches(1.6):
            remove_shape(sh)
    shape_text(s7.shapes[1], "Top-5% của test D1 bắt được 47 trong 92 lượt dương", 24, GREEN, True)
    shape_text(s7.shapes[2], "Test D1: 358.813 dòng · 92 lượt dương · 54 CVE riêng · KTC 95% bootstrap", 13, MUTED)
    metrics = pd.read_csv(RUN / "results" / "test_metrics.csv").set_index("policy")
    pvals = pd.read_csv(RUN / "results" / "mcnemar_holm.csv").set_index("comparison")["p_holm"].to_dict()
    model_order = ["GBM", "CVSS", "LR", "CVSSxEPSS", "SH_TIERS", "CVSS_EPSS_EXPL_W", "EPSS"]
    display_names = {"GBM": "PITRank-GBM", "CVSS": "CVSS", "LR": "Logistic Regression", "CVSSxEPSS": "CVSS × EPSS", "SH_TIERS": "SH tiers", "CVSS_EPSS_EXPL_W": "CVSS+EPSS+exploit", "EPSS": "EPSS"}
    table_rows = []
    for key in model_order:
        m = metrics.loc[key]
        p = "—" if key == "GBM" else f"{pvals.get('GBM vs ' + key, float('nan')):.3f}"
        ci = f"{m['recall@5%']*100:.1f}% [{m['recall@5%_lo']*100:.1f}; {m['recall@5%_hi']*100:.1f}]"
        table_rows.append([display_names[key], ci, f"{m['ap']:.4f}", p])
    add_table(s7, table_rows, ["Chính sách", "Recall@5% [KTC 95%]", "AP", "p Holm vs GBM"], 0.82, 1.97, [3.0, 4.3, 1.55, 2.75], 0.54, 12)
    add_text(s7, "* p Holm < 0,05. Recall@5%: tỷ lệ CVE dương nằm trong 5% đầu danh sách; AP: Average Precision.", 0.86, 6.45, 11.5, 0.34, 10, MUTED, align=PP_ALIGN.LEFT)

    # The paired test and explanatory analysis; keep the table light and readable.
    s8 = prs.slides[7]
    shape_text(s8.shapes[1], "Có cải thiện so với EPSS; chưa chứng minh vượt CVSS", 24, GREEN, True)
    shape_text(s8.shapes[2], "p Holm < 0,05: EPSS (0,033), CVSS+EPSS+exploit (0,041). Chưa đủ: CVSS (0,173), CVSS×EPSS (0,145).", 12, MUTED)

    # Cross-dataset values as a full-width table, without summary cards.
    s9 = prs.slides[8]
    for sh in list(s9.shapes):
        if sh.top > Inches(1.6):
            remove_shape(sh)
    shape_text(s9.shapes[1], "Kết quả thay đổi theo tập; mô hình yếu với CVE cũ", 23, GREEN, True)
    shape_text(s9.shapes[2], "Mô hình đã khóa trước khi chạy D2–D5; các tập có cửa sổ thời gian và nhãn khác nhau.", 13, MUTED)
    cross_ds = pd.read_csv(CROSS / "cross_dataset_datasets.csv").set_index("dataset")
    cross_m = pd.read_csv(CROSS / "cross_dataset_metrics.csv")
    cross_rows = []
    desc = {"D1": "KEV · 90 ngày", "D2": "KEV · 180 ngày", "D3": "Bộ giữa kỳ", "D4": "CVE 2023–24", "D5": "Exploit-DB"}
    for ds in ["D1", "D2", "D3", "D4", "D5"]:
        group = cross_m[cross_m.dataset == ds]
        gbm = group[group.policy == "GBM"].iloc[0]
        best = group.loc[group["recall@5%"].idxmax()]
        cross_rows.append([ds, desc[ds], f"{int(cross_ds.loc[ds,'rows']):,}\n{int(cross_ds.loc[ds,'positives'])} dương", f"{gbm['recall@5%']:.3f}", f"{best.policy} · {best['recall@5%']:.3f}"])
    add_table(s9, cross_rows, ["Tập", "Dữ liệu / nhãn", "Dòng / dương", "GBM Recall@5%", "Cao nhất"], 0.82, 1.97, [0.9, 3.0, 2.0, 2.15, 3.55], 0.72, 12)
    add_text(s9, "Các tập D2–D5 khác mốc hoặc khác nhãn; dùng để kiểm tra độ bền, không gộp thành một điểm chung.", 0.86, 6.43, 11.5, 0.35, 10, MUTED, align=PP_ALIGN.LEFT)

    # Clarify the same-dataset baseline versus the paper's different risk index.
    s10 = prs.slides[9]
    shape_text(s10.shapes[1], "Trên cùng D1, Recall@5% tăng 14,6 điểm phần trăm", 23, GREEN, True)
    shape_text(s10.shapes[2], "CVSS × EPSS 0,362 → PITRank-GBM 0,508 · KTC 95% chênh [0,032; 0,251] · p Holm=0,145", 12, MUTED)
    add_text(s10, "Lưu ý: 0,586 trong bài báo là chỉ số rủi ro trung bình cấp county; khác Recall@5%, nên không so trực tiếp 0,508 với 0,586.", 0.82, 6.18, 11.9, 0.42, 10, MUTED, bold=True, align=PP_ALIGN.LEFT)

    # Clear and accurate limitations on the final content slide.
    s11 = prs.slides[10]
    shape_text(s11.shapes[1], "Kết quả, hạn chế và hướng phát triển", 25, GREEN, True)
    shape_text(s11.shapes[2], "Đây là kết quả thực nghiệm trên dữ liệu công khai; mức hơn kém phụ thuộc tập và thước đo.", 13, MUTED)
    shape_text(s11.shapes[7], "Recall@5% của PITRank-GBM là 50,8%.\nHơn EPSS có ý nghĩa sau hiệu chỉnh Holm (p=0,033).\n45/45 kiểm thử đạt; chạy trên D1–D5.\nCVSS dựng lại theo thời gian khớp 99,57%.", 12, TEXT)
    shape_text(s11.shapes[9], "Test chỉ có 92 lượt dương, 54 CVE riêng.\nChưa chứng minh hơn CVSS (p=0,173) hay công thức bài báo (p=0,145).\nỞ D4, GBM 0,333 thấp hơn EPSS 0,417.\nDữ liệu Internet công khai không chứng minh máy đã được vá.", 11, TEXT)
    shape_text(s11.shapes[11], "Bổ sung CVE cũ và nhiều mốc lịch sử.\nThử nghiệm trên dữ liệu độc lập, mở rộng nhãn khai thác.\nĐánh giá lại hiệu chuẩn xác suất và chi phí vá.\nTheo dõi drift rồi cập nhật mô hình định kỳ.", 11, TEXT)

    prs.save(PPT_OUT)


def build_docx():
    doc = Document()
    section = doc.sections[0]
    section.top_margin = DInches(0.65)
    section.bottom_margin = DInches(0.65)
    section.left_margin = DInches(0.8)
    section.right_margin = DInches(0.8)
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = DPt(11)
    normal.font.color.rgb = DRGB(35, 47, 40)
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = title.add_run("LỜI THUYẾT TRÌNH THEO SLIDE")
    r.bold = True
    r.font.size = DPt(20)
    r.font.name = "Georgia"
    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rr = subtitle.add_run("Ưu tiên vá lỗ hổng CVE theo dữ liệu điểm-thời-gian với CVSS, EPSS và CISA KEV")
    rr.italic = True
    rr.font.size = DPt(12)
    doc.add_paragraph("Nguyễn Hưng Văn Khánh · MSSV 11500080021 · Thời lượng gợi ý: khoảng 7 phút")
    doc.add_paragraph("Cách dùng: mở đúng slide, nhìn gạch đầu dòng “Nhìn vào”, rồi nói tự nhiên theo đoạn bên dưới. Các công thức và ghi chú bổ sung chỉ để chuẩn bị trả lời câu hỏi, không cần đọc hết.")

    scripts = [
        ("Slide 1 – Bìa", "10 giây", "Nhìn vào: tên đề tài và tên sinh viên.", "Em xin chào thầy và các bạn. Em là Nguyễn Hưng Văn Khánh. Hôm nay em trình bày đề tài ưu tiên vá lỗ hổng CVE bằng dữ liệu theo thời gian, sử dụng CVSS, EPSS và CISA KEV."),
        ("Slide 2 – Nội dung", "10 giây", "Nhìn vào: bốn phần trình bày.", "Bài của em gồm bốn phần: bài báo nền tảng, dữ liệu và phương pháp, kết quả thực nghiệm, cuối cùng là hạn chế và hướng phát triển."),
        ("Slide 3 – Bối cảnh", "30 giây", "Nhìn vào: số CVE công bố so với số CVE vào KEV.", "Mỗi năm có rất nhiều CVE, nhưng chỉ một phần nhỏ được CISA đưa vào danh sách KEV là các lỗ hổng đã bị khai thác. Vì vậy, nếu chỉ vá theo điểm CVSS cao nhất thì nhóm vận hành có thể tốn nguồn lực mà vẫn bỏ sót lỗ hổng đang có nguy cơ bị khai thác. Câu hỏi của đề tài là nên ưu tiên CVE nào trước."),
        ("Slide 4 – Bài báo gốc và phần kế thừa", "45 giây", "Nhìn vào: ảnh trang đầu bài báo, số 0,586 và các hạn chế.", "Bài báo của Harry và cộng sự đăng trên Journal of Cybersecurity năm 2025. Nhóm tác giả đo bề mặt tấn công của 42.735 thiết bị Internet tại 3.095 county ở Mỹ. Họ ghép CVE rồi dùng CVSS nhân EPSS để tính rủi ro trung bình theo county; con số 0,586 là chỉ số ở cấp county. Bài báo bị giới hạn bởi dữ liệu CVE ghép được cho khoảng 32% county, chỉ chụp dữ liệu một lần và không xác nhận trực tiếp lỗ hổng đã bị khai thác hay đã vá. Đề tài của em kế thừa CVSS và EPSS, nhưng chuyển sang xếp hạng từng CVE tại từng mốc thời gian và kiểm tra nhãn KEV trong 90 ngày sau đó."),
        ("Slide 5 – Dữ liệu và ba tệp", "35 giây", "Nhìn vào: train.csv.gz, validation.csv.gz, test.csv.gz.", "Dữ liệu lấy từ NVD, FIRST EPSS, CISA KEV và nguồn exploit công khai. Mỗi dòng là trạng thái một CVE tại một mốc cắt. Em tách dữ liệu theo thời gian thành train, validation và test, không trộn ngẫu nhiên. Tập train có 177.289 dòng, validation 157.240 dòng và test 358.813 dòng. Các con số nhãn dương trên slide là số lượt theo mốc; test có 92 lượt dương tương ứng 54 CVE riêng. Validation dùng chọn cấu hình; test được giữ để báo cáo cuối."),
        ("Slide 6 – Kiến trúc và kiểm thử", "40 giây", "Nhìn theo mũi tên: dữ liệu tại T → 17 đặc trưng → PITRank-GBM → danh sách ưu tiên; dưới là ba tập thời gian.", "Tại mỗi mốc T, mô hình chỉ dùng thông tin đã có trước hoặc đúng tại T. Em tạo 17 đặc trưng thuộc bốn nhóm: CVSS, EPSS, bằng chứng khai thác và metadata. Thuật toán là HistGradientBoostingClassifier, trong đề tài đặt tên PITRank-GBM, chạy ensemble mười seed. Mô hình ước lượng khả năng CVE vào KEV trong 90 ngày, rồi xếp hạng giảm dần để hỗ trợ chọn top 1, 5 hoặc 10 phần trăm cần xem xét. Cấu hình được chọn trên validation; test không dùng để chỉnh tham số. Bộ kiểm thử tự động đạt 45 trên 45."),
        ("Slide 7 – Bảng kết quả chính", "50 giây", "Nhìn vào: Recall@5%, khoảng tin cậy, AP và p Holm.", "Đây là bảng so sánh trên tập test D1. Ở giới hạn xem xét 5% danh sách, PITRank-GBM đạt Recall 50,8%, khoảng tin cậy 95% từ 40,6 đến 60,7%. Nghĩa là mô hình đưa vào nhóm 5% đầu khoảng một nửa số lượt CVE dương của tập test. CVSS đạt 40,8%, hồi quy logistic 47,9%, còn công thức CVSS nhân EPSS đạt 36,2%. Cột AP đánh giá khả năng xếp hạng trên toàn danh sách; cột p đã hiệu chỉnh Holm cho so sánh cặp với GBM. Đây là kết quả quan sát được trên D1, chưa tự nó chứng minh mô hình luôn tốt hơn."),
        ("Slide 8 – Kiểm định và giải thích", "40 giây", "Nhìn vào: p Holm và ba đặc trưng SHAP.", "Kiểm định cặp cho thấy PITRank-GBM hơn EPSS với p Holm bằng 0,033 và hơn biến thể kết hợp CVSS, EPSS, exploit với p bằng 0,041. Nhưng khi so với CVSS, p bằng 0,173; so với công thức CVSS nhân EPSS, p bằng 0,145. Vì vậy em chưa kết luận mô hình hơn có ý nghĩa thống kê so với hai cách đó. SHAP cho thấy EPSS, tuổi CVE và CVSS là ba nhóm đặc trưng có ảnh hưởng lớn trong mô hình."),
        ("Slide 9 – Kiểm tra trên năm tập", "35 giây", "Nhìn vào: cột Recall@5% của GBM và mô hình đứng đầu từng tập.", "Em giữ nguyên mô hình rồi chạy thêm trên bốn tập khác. Kết quả thay đổi theo dữ liệu: GBM tốt nhất ở D1, đứng gần đầu ở D2 và D3, nhưng ở tập CVE cũ D4 chỉ đạt 0,333 và thấp hơn EPSS 0,417. Trên D5, nhãn chuyển sang exploit công khai nên đây là bài toán khác. Các tập này giúp thấy rõ giới hạn tổng quát hóa, chứ không nên gộp thành một điểm duy nhất."),
        ("Slide 10 – Đối chiếu bài báo", "40 giây", "Nhìn vào: 0,362 → 0,508 và dòng lưu ý 0,586.", "Để so sánh cùng một thước đo trên cùng tập D1, em chạy lại công thức CVSS nhân EPSS ở cấp CVE. Recall@5% của công thức là 0,362; PITRank-GBM là 0,508, chênh 14,6 điểm phần trăm. Tuy nhiên p Holm là 0,145 nên chưa đủ bằng chứng nói GBM vượt công thức một cách có ý nghĩa. Con số 0,586 trong bài báo là chỉ số rủi ro trung bình theo county, không phải Recall@5%; hai số khác thước đo nên không so trực tiếp."),
        ("Slide 11 – Kết luận, hạn chế, phát triển", "40 giây", "Nhìn vào: ba cột kết quả, hạn chế và hướng phát triển.", "Đề tài đã xây dựng dữ liệu theo thời gian, kiểm thử đạt và đánh giá trên năm tập. Hạn chế chính là tập test chỉ có 92 lượt dương, mô hình chưa chứng minh hơn CVSS hay công thức bài báo, và kết quả yếu với CVE cũ. Bài báo nền tảng cũng bị giới hạn ở độ phủ ghép CVE và không kiểm chứng trạng thái khai thác hoặc vá. Hướng tiếp theo là bổ sung lịch sử CVE cũ, thêm nguồn exploit độc lập và đánh giá theo chi phí vá thực tế."),
        ("Slide 12 – Cảm ơn", "5 giây", "Nhìn vào: dòng cảm ơn.", "Em xin cảm ơn thầy và các bạn đã lắng nghe. Em sẵn sàng trả lời câu hỏi ạ."),
    ]
    for heading, duration, cue, speech in scripts:
        doc.add_heading(heading, level=1)
        p = doc.add_paragraph()
        p.paragraph_format.space_after = DPt(2)
        r = p.add_run(f"Thời lượng: {duration}. ")
        r.bold = True
        r.font.color.rgb = DRGB(167, 123, 43)
        p.add_run(cue)
        p2 = doc.add_paragraph()
        p2.paragraph_format.space_after = DPt(8)
        p2.paragraph_format.line_spacing = 1.05
        p2.add_run(f"“{speech}”")

    doc.add_page_break()
    doc.add_heading("Ghi chú dự phòng – công thức và cách nói số liệu", level=1)
    doc.add_paragraph("Không cần đọc hết phần này; dùng khi thầy hỏi cách mô hình tạo điểm.")
    doc.add_heading("Cách giải thích thuật toán", level=2)
    doc.add_paragraph("HistGradientBoosting là mô hình cây tăng cường: mỗi cây mới học phần sai số còn lại của các cây trước. Có thể mô tả ngắn bằng Fₘ(x) = Fₘ₋₁(x) + ηhₘ(x), trong đó hₘ là cây ở bước m và η là tốc độ học. Đầu ra được chuyển thành xác suất P(y=1|x)=1/(1+e^(−F(x))). Mô hình xếp các CVE theo xác suất giảm dần. Nhãn y=1 nếu CVE được thêm vào CISA KEV trong 90 ngày sau mốc T.")
    doc.add_paragraph("Trong lần chạy báo cáo, cấu hình GBM được chọn trên validation: learning_rate=0,05, max_depth=3, max_iter=200; kết quả chính dùng ensemble 10 seed. Các công thức trên dùng giải thích nguyên lý, không phải toàn bộ chi tiết nội bộ của thư viện.")
    doc.add_heading("Cách diễn giải so sánh", level=2)
    doc.add_paragraph("Recall@5% = số nhãn dương nằm trong top 5% / tổng số nhãn dương. 50,8% − 36,2% = 14,6 điểm phần trăm; đây là chênh lệch tuyệt đối, không gọi là 14,6% sai số tương đối. KTC bootstrap 95% của chênh lệch là [3,2; 25,1] điểm phần trăm; kiểm định McNemar có hiệu chỉnh Holm p=0,145, nên kết luận an toàn là điểm ước lượng cao hơn nhưng chưa có ý nghĩa thống kê ở mức 0,05.")
    doc.add_paragraph("0,586 trong bài báo là rủi ro trung bình theo county, không phải Recall@5%. Khi bị hỏi “kết quả của em có hơn bài báo không?”, trả lời: “Em có chạy lại công thức CVSS×EPSS trên cùng D1 để có phép so sánh cùng thước đo; điểm GBM cao hơn 14,6 điểm phần trăm nhưng kiểm định chưa đủ ý nghĩa. Em không so trực tiếp Recall@5% với chỉ số county 0,586 của bài báo.”")
    doc.add_heading("Ba tệp dữ liệu", level=2)
    doc.add_paragraph("Trong output/data_splits có train.csv.gz, validation.csv.gz, test.csv.gz và manifest.csv. Cột y là nhãn 90 ngày. Train để fit mô hình; validation để chọn siêu tham số; test chỉ để báo cáo. Bản train xuất đủ cohort; pipeline lấy mẫu 20% nhãn âm lúc huấn luyện. Hai tháng embargo được giữ giữa các tập để tránh cửa sổ nhãn 90 ngày chồng lấn.")
    doc.add_heading("Nếu thầy hỏi về hạn chế", level=2)
    doc.add_paragraph("Nêu ba ý: (1) ít nhãn dương nên khoảng tin cậy còn rộng; (2) chưa chứng minh hơn CVSS/công thức CVSS×EPSS, và D4 cho thấy yếu trên CVE cũ; (3) KEV/Exploit-DB là tín hiệu công khai, không xác nhận máy cụ thể còn dễ tổn thương hay đã vá. Đây cũng là hướng phát triển tiếp theo.")
    doc.save(DOC_OUT)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    export_splits()
    build_ppt()
    build_docx()
    print(PPT_OUT)
    print(DOC_OUT)
    print(SPLIT_DIR)


if __name__ == "__main__":
    main()
