"""Build output/Slide_cuoi_ky_DT137.pptx (14 slides) from a finished run (python-pptx).

    python -X utf8 tools/build_final_slides.py [--run experiments/final_X]

Style follows the classmate's final-term deck the student shared (same course, same lecturer):
plain white 16:9, Times New Roman everywhere, black text, bold titles top-left ("1. Giới thiệu", ...),
bold sub-headings, short plain bullets, "Hình N:" captions under figures, grid tables with "Bảng N." under them,
small page number bottom-right. As the student asked: no table of contents, no logo, no school name, 14 slides.
Evaluation form asked by the student: baselines = the ranking models; run them on the DT137 dataset (D1)
and on related datasets (D2-D5, src/final/cross_dataset.py -> experiments/cross_dataset_*) to check that the
model also works on other data.
All numbers are read from the run CSVs / JSON, experiments/cross_dataset_* and experiments/paper_comparison_*.
No speaker notes by default; --notes adds them from docs/KICH_BAN_THUYET_TRINH.md ("### Slide N" sections).
"""
import argparse
import glob
import json
import pathlib
import re
import sys

import pandas as pd
from lxml import etree
from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from build_final_pdf import COVER_INFO  # noqa: E402

BLACK = RGBColor(0, 0, 0)
GREY = RGBColor(0x59, 0x59, 0x59)
FONT = "Times New Roman"
SW, SH = 13.333, 7.5
FIGS = ROOT / "output" / "slide_figs"
MODELS = [("CVSS", "CVSS"), ("EPSS", "EPSS"), ("CVSSxEPSS", "CVSS × EPSS (bài báo gốc)"),
          ("SH_TIERS", "Luật tầng KEV→EPSS→CVSS"), ("CVSS_EPSS_EXPL_W", "CVSS + EPSS + Exploit"),
          ("LR", "Hồi quy logistic"), ("GBM", "PITRank-GBM (đề xuất)")]
DS_SHORT = {"D1": ("D1 – DT137-PIT (tập chính)", "Vào KEV trong 90 ngày", "Tập chính của đề tài"),
            "D2": ("D2 – DT137-PIT, nhãn 180 ngày", "Vào KEV trong 180 ngày", "Khác thời gian và nhãn"),
            "D3": ("D3 – Bộ dữ liệu giữa kỳ", "Vào KEV sau 17/06/2026", "Dữ liệu bài giữa kỳ"),
            "D4": ("D4 – CVE cũ 2023–2024", "Vào KEV trong 90 ngày", "CVE khác hẳn, chưa từng học"),
            "D5": ("D5 – Nhãn Exploit-DB", "Có exploit công khai trong 90 ngày", "Nguồn nhãn khác (không phải KEV)")}


def fmt(x, d=3):
    return f"{x:.{d}f}".replace(".", ",")


def pct(x, d=1):
    return f"{100 * x:.{d}f}%".replace(".", ",")


def num(x):
    return f"{int(x):,}".replace(",", ".")


def add_runs(p, text, size, bold=False, italic=False, color=BLACK):
    """Text with **bold** segments."""
    for k, part in enumerate(re.split(r"\*\*", text)):
        if not part:
            continue
        r = p.add_run()
        r.text = part
        f = r.font
        f.size, f.name, f.bold, f.italic = Pt(size), FONT, bold or (k % 2 == 1), italic
        f.color.rgb = color


def bullet(p, mar=0.3, char="•"):
    pPr = p._p.get_or_add_pPr()
    pPr.set("marL", str(int(Inches(mar))))
    pPr.set("indent", str(int(Inches(-0.25))))
    etree.SubElement(pPr, qn("a:buFont"), typeface="Arial")
    etree.SubElement(pPr, qn("a:buChar"), char=char)


class Deck:
    def __init__(self):
        self.p = Presentation()
        self.p.slide_width, self.p.slide_height = Inches(SW), Inches(SH)
        self.n = 0
        self.fig_no = 0
        self.tab_no = 0

    def slide(self, title=None, sub=None):
        s = self.p.slides.add_slide(self.p.slide_layouts[6])
        self.n += 1
        y = 0.4
        if title:
            self.line(s, title, 0.55, y, 12.2, 24, bold=True)
            y += 0.6
        if sub:
            self.line(s, sub, 0.6, y, 12.2, 22, bold=True)
        if self.n > 1:
            ft = s.shapes.add_textbox(Inches(SW - 1.3), Inches(SH - 0.5), Inches(0.9), Inches(0.35)).text_frame.paragraphs[0]
            ft.alignment = PP_ALIGN.RIGHT
            add_runs(ft, str(self.n), 14, color=GREY)
        return s

    def line(self, s, txt, x, y, w, size, bold=False, align=None, italic=False, h=0.5):
        tf = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)).text_frame
        tf.word_wrap = True
        p = tf.paragraphs[0]
        if align is not None:
            p.alignment = align
        add_runs(p, txt, size, bold=bold, italic=italic)
        return tf

    def text(self, s, items, x, y, w, h, size=18, gap=6, ls=1.1):
        """items: list of (kind, text). kind: h = bold sub-heading, b = • bullet, a = → take-away, p = plain line."""
        tf = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h)).text_frame
        tf.word_wrap = True
        for i, (kind, txt) in enumerate(items):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.space_after = Pt(gap)
            p.line_spacing = ls
            if kind == "h":
                p.space_before = Pt(4 if i else 0)
                add_runs(p, txt, size + 2, bold=True)
            elif kind == "b":
                bullet(p)
                add_runs(p, txt, size)
            elif kind == "a":
                add_runs(p, "→ " + txt, size)
            else:
                add_runs(p, txt, size)
        return tf

    def caption(self, s, prefix, txt, x, y, w, size=16):
        self.line(s, f"{prefix} {txt}", x, y, w, size, align=PP_ALIGN.CENTER, h=0.4)

    def figure(self, s, path, x, y, w, h, cap=None):
        """Fit image into box (x,y,w,h) keeping aspect, centred horizontally; caption 'Hình N:' below."""
        iw, ih = Image.open(path).size
        sc = min(w / iw, h / ih)
        dw, dh = iw * sc, ih * sc
        px = x + (w - dw) / 2
        s.shapes.add_picture(str(path), Inches(px), Inches(y), Inches(dw), Inches(dh))
        if cap:
            self.fig_no += 1
            self.caption(s, f"Hình {self.fig_no}:", cap, x - 0.3, y + dh + 0.03, w + 0.6)
        return y + dh + (0.45 if cap else 0)

    def table(self, s, df, x, y, w, cap=None, size=14, row_h=0.4, col_w=None, bold_rows=()):
        """Plain grid table (thin black lines, no fill) with 'Bảng N.' caption under it."""
        rows, cols = df.shape[0] + 1, df.shape[1]
        gt = s.shapes.add_table(rows, cols, Inches(x), Inches(y), Inches(w), Inches(row_h * rows))
        t = gt.table
        tblPr = t._tbl.tblPr
        for a in ("firstRow", "bandRow"):
            tblPr.set(a, "0")
        sid = tblPr.find(qn("a:tableStyleId"))
        if sid is not None:
            sid.text = "{2D5ABB26-0587-4C30-8999-92F81FD0307C}"  # "No Style, No Grid"
        if col_w:
            tot = sum(col_w)
            for j, cw in enumerate(col_w):
                t.columns[j].width = Emu(int(Inches(w * cw / tot)))
        for i in range(rows):
            t.rows[i].height = Emu(int(Inches(row_h)))
        vals = [list(map(str, df.columns))] + [[str(v) for v in r] for r in df.itertuples(index=False)]
        for i in range(rows):
            for j in range(cols):
                c = t.cell(i, j)
                c.margin_left = c.margin_right = Inches(0.06)
                c.margin_top = c.margin_bottom = Inches(0.03)
                c.vertical_anchor = MSO_ANCHOR.MIDDLE
                tf = c.text_frame
                tf.word_wrap = True
                add_runs(tf.paragraphs[0], vals[i][j], size, bold=(i - 1) in bold_rows)
                tcPr = c._tc.get_or_add_tcPr()
                for child in list(tcPr):
                    tcPr.remove(child)
                for tag in ("lnL", "lnR", "lnT", "lnB"):
                    e = etree.SubElement(tcPr, qn(f"a:{tag}"), w=str(int(Pt(0.75))))
                    sf = etree.SubElement(e, qn("a:solidFill"))
                    etree.SubElement(sf, qn("a:srgbClr"), val="000000")
                etree.SubElement(tcPr, qn("a:noFill"))
        yb = y + row_h * rows
        if cap:
            self.tab_no += 1
            self.caption(s, f"Bảng {self.tab_no}.", cap, x, yb + 0.08, w)
            yb += 0.5
        return yb


def paper_page():
    """First page of the base paper (tyae032.pdf, in the course folder) as a picture for slide 2."""
    f = FIGS / "paper_tyae032_page1.png"
    pdf = ROOT.parent / "tyae032.pdf"
    if not f.exists() and pdf.exists():
        import pymupdf
        FIGS.mkdir(parents=True, exist_ok=True)
        pymupdf.open(pdf)[0].get_pixmap(dpi=110).save(f)
    return f if f.exists() else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--notes", action="store_true", help="also write speaker notes from docs/KICH_BAN_THUYET_TRINH.md")
    a = ap.parse_args()
    want_notes = a.notes
    run = pathlib.Path(a.run) if a.run else pathlib.Path(sorted(glob.glob(str(ROOT / "experiments" / "final_2*")))[-1])
    res, fig = run / "results", run / "figures"
    t = pd.read_csv(res / "test_metrics.csv")
    g = t.set_index("policy")
    mc = pd.read_csv(res / "mcnemar_holm.csv")
    mh = mc.assign(o=mc.comparison.str.split(" vs ").str[1]).set_index("o")
    sp = pd.read_csv(res / "split_summary.csv").set_index("split")
    op = pd.read_csv(res / "operating_point_tau.csv").set_index("policy")
    sd = pd.read_csv(res / "seed_stability.csv").groupby("model")["recall@5%"].agg(["mean", "std"])
    audit = json.load(open(run / "dataset" / "data_audit.json", encoding="utf-8"))
    rv = audit["replay_vs_snapshot_validation"]
    events = sum(w["total_events"] for w in audit["history_windows"])
    cx = pathlib.Path(sorted(glob.glob(str(ROOT / "experiments" / "cross_dataset_*")))[-1])
    xm = pd.read_csv(cx / "cross_dataset_metrics.csv")
    xd = pd.read_csv(cx / "cross_dataset_datasets.csv").set_index("dataset")
    xmc = pd.read_csv(cx / "cross_dataset_mcnemar.csv")
    pv = xm.pivot(index="dataset", columns="policy", values="recall@5%")
    pap = xm.pivot(index="dataset", columns="policy", values="ap")
    dss = list(pv.index)
    pc = pathlib.Path(sorted(glob.glob(str(ROOT / "experiments" / "paper_comparison_*")))[-1])
    summ = json.load(open(pc / "summary.json", encoding="utf-8"))
    pfg = summ["paper_formula_vs_gbm"]
    cv = json.load(open(pc / "cpe_validation.json", encoding="utf-8"))
    c = COVER_INFO
    d = Deck()

    # 1 ---------------------------------------------------------------- cover (no school name, no logo)
    s = d.slide()
    tf = d.line(s, "BÀI BÁO CÁO CUỐI KỲ", 0.8, 1.0, SW - 1.6, 30, bold=True, align=PP_ALIGN.CENTER, h=1.8)
    p = tf.add_paragraph()
    p.alignment = PP_ALIGN.CENTER
    add_runs(p, "ĐỀ TÀI: ƯU TIÊN VÁ LỖ HỔNG CVE THEO DỮ LIỆU ĐIỂM-THỜI-GIAN VỚI CVSS, EPSS VÀ CISA KEV", 30, bold=True)
    box = s.shapes.add_textbox(Inches(3.5), Inches(3.9), Inches(7.5), Inches(2.6)).text_frame
    box.word_wrap = True
    for i, (k, v) in enumerate([("Sinh viên thực hiện", c["student"]), ("MSSV", c["student_id"]), ("Lớp", "11_ĐH_THMT"),
                                ("Môn học", c["course"]), ("GVHD", c["lecturer"])]):
        p = box.paragraphs[0] if i == 0 else box.add_paragraph()
        p.space_after = Pt(4)
        add_runs(p, f"{k}:  {v}", 20, bold=True)

    # 2 ---------------------------------------------------------------- paper summary
    s = d.slide("1. Giới thiệu", "Tóm tắt bài báo")
    d.line(s, "Harry, Sivan-Sevilla, McDermott (2025) — Journal of Cybersecurity, tyae032 · DOI 10.1093/cybsec/tyae032",
           0.6, 1.55, 7.3, 16, h=0.6)
    d.text(s, [("h", "Vấn đề cốt lõi"),
               ("b", "Chính quyền các county ở Mỹ để lộ rất nhiều thiết bị ra Internet, nhưng chưa ai đo bề mặt tấn công đó lớn và nguy hiểm cỡ nào."),
               ("b", "Tác giả quét 42.735 thiết bị của 3.095 county (98% số county) bằng Shodan/Censys, rồi ghép phiên bản phần mềm với CVE trên NVD."),
               ("b", "Rủi ro = trung bình CVSS × trung bình EPSS, tức là \"lỗ hổng nặng cỡ nào\" nhân \"khả năng bị đánh thật\"."),
               ("h", "Kết quả & Kết luận"),
               ("b", "County càng đông dân thì bề mặt tấn công càng lớn, nhưng nhiều CVE không có nghĩa là dễ bị khai thác hơn."),
               ("b", "Chỉ khoảng 32% county ghép được CVE, vì Shodan hay ghi phiên bản là \"Unknown\"."),
               ("b", "Điểm chỉ tính một lần, không kiểm tra lại với lỗ hổng bị khai thác thật.")],
           0.6, 2.15, 7.0, 4.9, size=15, gap=3)
    pg = paper_page()
    if pg:
        yb = d.figure(s, pg, 8.6, 1.5, 3.6, 3.9)
        d.line(s, "Nguồn: https://doi.org/10.1093/cybsec/tyae032", 7.9, yb + 0.02, 5.0, 13, align=PP_ALIGN.CENTER, h=0.35)
    d.line(s, "Bài báo chấm điểm rủi ro, nhưng chưa kiểm chứng điểm đó có đúng hay không.", 7.9, 5.95, 5.0, 20, bold=True, h=0.9)

    # 3 ---------------------------------------------------------------- Hình 1: models on all datasets
    s = d.slide("1. Giới thiệu")
    d.figure(s, cx / "fig_cross_dataset.png", 1.2, 1.0, SW - 2.4, 5.35,
             cap=f"Hiệu suất các mô hình trên {len(dss)} tập dữ liệu (Recall@5%: tỉ lệ CVE nguy hiểm bắt được khi chỉ vá 5%)")

    # 4 ---------------------------------------------------------------- Bảng 1: datasets
    s = d.slide()
    dsr = pd.DataFrame([[DS_SHORT[k][0], f"{xd.loc[k, 'cutoffs']} mốc", f"{num(xd.loc[k, 'rows'])} dòng / {num(xd.loc[k, 'cves'])} CVE",
                         num(xd.loc[k, "positives"]), DS_SHORT[k][1], DS_SHORT[k][2]] for k in dss],
                       columns=["Tập dữ liệu", "Mốc cắt", "Quy mô", "Lượt dương", "Nhãn", "Khác D1 ở chỗ"])
    yb = d.table(s, dsr, 0.6, 0.55, SW - 1.2, cap="Tổng hợp các tập dữ liệu dùng để đánh giá mô hình", size=15, row_h=0.72,
                 col_w=[3.0, 1.1, 2.9, 1.2, 2.6, 2.9])
    d.line(s, "→ D1 là tập chính; D2–D5 dùng để kiểm tra mô hình có chạy tốt trên dữ liệu khác, không chỉ trên dữ liệu của em. "
              "Tất cả lấy từ nguồn công khai: NVD, EPSS, CISA KEV, Exploit-DB, Metasploit.",
           0.6, yb + 0.25, SW - 1.2, 17, h=0.9)

    # 5 ---------------------------------------------------------------- gaps
    s = d.slide("Khoảng trống trong nghiên cứu ưu tiên vá CVE")
    d.text(s, [("h", "Dữ liệu"),
               ("b", "Bài giữa kỳ của em lấy CVSS tải tháng 9 để chấm mốc tháng 6, trong khi 11.331 bản ghi đã bị sửa sau mốc đó → vô tình \"nhìn trước tương lai\"."),
               ("b", "Chỉ có 1 mốc thời gian, 1 tập dữ liệu và 24 nhãn dương, quá ít để tin kết quả."),
               ("h", "Phương pháp đánh giá"),
               ("b", "Trọng số 70:30 tự đặt, không có tập validation để chọn trước rồi khóa lại."),
               ("b", "Các bài chủ yếu đưa ra một con số, thiếu khoảng tin cậy và kiểm định khi so các cách xếp hạng."),
               ("b", "Chưa thử mô hình trên tập dữ liệu khác để xem có còn tốt không."),
               ("b", "Bài báo gốc chấm điểm nhưng không kiểm tra lại với khai thác thật (KEV).")],
           0.9, 1.2, 11.6, 5.7, size=18, gap=5)

    # 6 ---------------------------------------------------------------- objectives
    s = d.slide("2. Mục tiêu")
    d.text(s, [("b", f"**Bộ dữ liệu:** dựng DT137-PIT-2025-2026 gồm 20 mốc cắt hằng tháng; tại mỗi mốc, CVE chỉ mang thông tin có trước mốc đó "
                     f"(phát lại {num(events)} sự kiện của NVD)."),
               ("b", "**Mô hình:** PITRank (gradient boosting) dùng 17 đặc trưng về CVSS, EPSS, exploit và thông tin CVE để đoán CVE nào vào KEV trong 90 ngày tới."),
               ("b", "**Đánh giá công bằng:** chọn tham số và ngưỡng trên validation, khóa lại rồi mới chạy test; so với 6 baseline bằng bootstrap, McNemar + Holm."),
               ("b", f"**Chạy trên nhiều tập dữ liệu:** ngoài tập chính D1, chạy thêm {len(dss) - 1} tập liên quan (D2–D{len(dss)}) với mô hình đã khóa, "
                     "để xem mô hình có tốt trên dữ liệu khác không.")],
           0.6, 1.25, 12.2, 5.6, size=20, gap=14, ls=1.15)

    # 7 ---------------------------------------------------------------- data + distribution
    s = d.slide("3. Dữ liệu và phương pháp")
    d.text(s, [("h", "Dữ liệu"),
               ("p", f"Nguồn công khai: NVD (179.385 CVE 2023–2026), EPSS, CISA KEV ({num(audit['kev_entries'])} CVE), Exploit-DB, Metasploit."),
               ("p", "Mỗi dòng là một CVE tại một mốc cắt T; nhãn = 1 nếu CVE vào KEV trong 90 ngày sau T."),
               ("h", "Phân phối"),
               ("p", f"Train 2025-02…10: {num(sp.loc['train', 'rows'])} dòng, {sp.loc['train', 'positives']} dương."),
               ("p", f"Validation 2026-01…03: {num(sp.loc['validation', 'rows'])} dòng, {sp.loc['validation', 'positives']} dương."),
               ("p", f"Test 2026-06…09: {num(sp.loc['test', 'rows'])} dòng, chỉ {sp.loc['test', 'positives']} dương "
                     f"({pct(sp.loc['test', 'positives'] / sp.loc['test', 'rows'], 3)})."),
               ("p", "Giữa các tập bỏ trống 2 tháng để nhãn không chồng lên nhau.")],
           0.6, 1.1, 5.7, 5.9, size=17, gap=3)
    d.figure(s, fig / "fig_dataset_cutoffs.png", 6.5, 1.3, 6.5, 4.6, cap="Số ứng viên và nhãn dương theo từng mốc cắt")

    # 8 ---------------------------------------------------------------- point-in-time build
    s = d.slide(None, "Xây dựng dữ liệu")
    d.text(s, [("b", f"Điểm CVSS trên NVD bị sửa liên tục. Em phát lại {num(events)} sự kiện của NVD Change History để biết đúng ngày T điểm là bao nhiêu."),
               ("b", f"Kiểm tra: bản dựng lại khớp {pct(rv['same_score'] / rv['compared'], 2)} điểm CVSS với bản NVD tải về."),
               ("b", "17,6% CVE dương có CVSS lúc cắt khác bản tải sau → dùng bản tải sau là gian lận vô tình."),
               ("b", "Exploit-DB, Metasploit chỉ được tính khi có ngày trước T.")],
           0.6, 1.0, 12.2, 2.7, size=18, gap=4)
    d.figure(s, fig / "fig_cvss_leakage.png", 2.4, 3.7, 8.5, 2.9, cap="Tỉ lệ CVE có CVSS tại mốc cắt khác bản NVD tải tháng 9/2026")

    # 9 ---------------------------------------------------------------- model + baselines
    s = d.slide(None, "Mô hình, baseline và huấn luyện")
    d.figure(s, fig / "fig_architecture.png", 0.6, 1.0, SW - 1.2, 3.6, cap="Kiến trúc PITRank")
    d.text(s, [("b", "Baseline: CVSS, EPSS, CVSS × EPSS (công thức bài báo gốc), luật tầng KEV→EPSS→CVSS, CVSS + EPSS + Exploit, hồi quy logistic."),
               ("b", "PITRank-GBM: 17 đặc trưng, gradient boosting, trung bình 10 seed."),
               ("b", "Ngưỡng τ* chọn trên validation ở ngân sách 5%, khóa lại rồi mới mở test; các tập D2–D5 không chỉnh gì thêm.")],
           0.6, 5.1, 12.2, 2.0, size=17, gap=2)

    # 10 --------------------------------------------------------------- results D1 + Bảng 2
    s = d.slide("4. Kết quả thực nghiệm", "Chạy 6 baseline và mô hình trên tập chính D1")
    d.text(s, [("p", f"Tập test có {num(sp.loc['test', 'rows'])} dòng và {sp.loc['test', 'positives']} lượt dương. Khi chỉ vá 5% danh sách, PITRank-GBM bắt được "
                     f"{fmt(g.loc['GBM', 'recall@5%'])} (KTC 95%: {fmt(g.loc['GBM', 'recall@5%_lo'])}–{fmt(g.loc['GBM', 'recall@5%_hi'])}), "
                     f"tức khoảng một nửa số CVE sắp bị khai thác. GBM hơn EPSS có ý nghĩa (Holm p = {fmt(mh.loc['EPSS', 'p_holm'])}), "
                     f"chưa hơn CVSS và hồi quy logistic có ý nghĩa.")],
           0.9, 1.55, 11.6, 1.3, size=16, gap=0)
    order = ["GBM", "LR", "CVSS", "CVSSxEPSS", "SH_TIERS", "CVSS_EPSS_EXPL_W", "EPSS"]
    lab = dict(MODELS)
    tab = pd.DataFrame({"Mô hình": [lab[k] for k in order],
                        "Recall@5%": [fmt(g.loc[k, "recall@5%"]) for k in order],
                        "KTC 95%": [f"{fmt(g.loc[k, 'recall@5%_lo'])}–{fmt(g.loc[k, 'recall@5%_hi'])}" for k in order],
                        "Recall@10%": [fmt(g.loc[k, "recall@10%"]) for k in order],
                        "AP": [fmt(g.loc[k, "ap"]) for k in order],
                        "McNemar (Holm p)": ["–"] + [fmt(mh.loc[k, "p_holm"]) for k in order[1:]]})
    d.table(s, tab, 1.4, 2.85, SW - 2.8, cap="Kết quả tổng hợp trên test của D1", size=15, row_h=0.46, col_w=[3.6, 1.5, 1.8, 1.6, 1.2, 2.1],
            bold_rows=(0,))

    # 11 --------------------------------------------------------------- all datasets table
    s = d.slide("4. Kết quả thực nghiệm", "Chạy trên các tập dữ liệu khác")
    rows = [[lb] + [fmt(pv.loc[k, m]) for k in dss] for m, lb in MODELS]
    t4 = pd.DataFrame(rows, columns=["Mô hình (Recall@5%)"] + [f"{k} ({num(xd.loc[k, 'positives'])})" for k in dss])
    yb = d.table(s, t4, 0.6, 1.6, 8.0, cap=f"Recall@5% trên {len(dss)} tập dữ liệu (trong ngoặc: số lượt dương)", size=14, row_h=0.47,
                 col_w=[3.2] + [1.3] * len(dss), bold_rows=(len(MODELS) - 1,))
    notes = []
    for k in dss:
        rk = int((pv.loc[k] > pv.loc[k, "GBM"] + 1e-12).sum()) + 1
        notes.append(f"{k}: GBM {fmt(pv.loc[k, 'GBM'])}, hạng {rk}/7; AP {fmt(pap.loc[k, 'GBM'])}" +
                     (" (AP cao nhất)" if pap.loc[k, "GBM"] >= pap.loc[k].max() - 1e-12 else ""))
    top2 = [k for k in dss if int((pv.loc[k] > pv.loc[k, "GBM"] + 1e-12).sum()) <= 1]
    learned_best = [k for k in dss if pv.loc[k].idxmax() in ("GBM", "LR")]
    d.text(s, [("b", x) for x in notes] +
           [("a", f"GBM nhất hoặc nhì ở {len(top2)}/{len(dss)} tập; mô hình học máy (GBM/LR) tốt nhất ở {', '.join(learned_best)}. "
                  "Với CVE cũ (D4) thì chưa tốt.")],
           8.8, 1.6, 4.3, 5.4, size=15, gap=5)

    # 12 --------------------------------------------------------------- confusion + stability
    s = d.slide("4. Kết quả thực nghiệm", "Ma trận nhầm lẫn và độ ổn định")
    o = op.loc["GBM"]
    d.figure(s, fig / "fig_confusion_tau.png", 0.6, 1.6, 5.4, 4.6, cap="Ma trận nhầm lẫn PITRank-GBM tại τ* (D1 test)")
    d.text(s, [("b", f"Tại τ* khóa từ validation: bắt đúng {num(o['tp'])}, bỏ sót {num(o['fn'])} → recall {fmt(o['recall'])}."),
               ("b", f"Báo nhầm {num(o['fp'])} CVE, precision chỉ {fmt(o['precision'], 4)} vì nhãn dương quá hiếm."),
               ("b", f"So với CVSS: bắt {num(op.loc['CVSS', 'tp'])}, bỏ sót {num(op.loc['CVSS', 'fn'])}; EPSS: bắt {num(op.loc['EPSS', 'tp'])}, bỏ sót {num(op.loc['EPSS', 'fn'])}."),
               ("b", f"Chạy 10 seed: GBM {fmt(sd.loc['GBM', 'mean'])} ± {fmt(sd.loc['GBM', 'std'])}, khá ổn định."),
               ("a", "Trong vá lỗi, bỏ sót một CVE bị khai thác đắt hơn báo nhầm, nên em ưu tiên recall.")],
           6.4, 1.7, 6.5, 5.2, size=17, gap=6)

    # 13 --------------------------------------------------------------- vs base paper
    s = d.slide("So sánh với bài báo gốc")
    comp = pd.DataFrame([
        ["Kiểm chứng với khai thác thật", "Không có", f"Nhãn CISA KEV và Exploit-DB"],
        ["Thời gian và số tập dữ liệu", "Chụp dữ liệu 1 lần", f"20 mốc cắt, chạy trên {len(dss)} tập dữ liệu"],
        ["Công thức CVSS × EPSS (Recall@5%)", "Không đo", f"{fmt(pfg['cvssxepss_recall5'])} → PITRank-GBM {fmt(pfg['gbm_recall5'])}"],
        ["Ghép CPE → CVE", "Qua Shodan, nhiều \"Unknown\"", f"Offline trên NVD: {num(cv['cves_indexed'])} CVE, 0 lần gọi API"],
        ["Phạm vi đo", "3.095 county, 42.735 thiết bị", "Không có (bài báo hơn ở điểm này)"],
    ], columns=["Tiêu chí", "Bài báo gốc", "Bài của em"])
    yb = d.table(s, comp, 0.9, 1.1, SW - 1.8, cap="So sánh bài báo gốc với đề tài", size=16, row_h=0.55, col_w=[3.4, 3.2, 4.9])
    d.text(s, [("b", f"Chênh lệch GBM − CVSS×EPSS: +{fmt(pfg['bootstrap_diff_recall5'])} (KTC 95% {fmt(pfg['bootstrap_diff_ci'][0])}–"
                     f"{fmt(pfg['bootstrap_diff_ci'][1])}), nhưng sau Holm p = {fmt(pfg['p_holm'])} nên chưa khẳng định chắc."),
               ("b", f"Bộ ghép CPE → CVE kiểm tra đúng {num(cv['boundary_checks_passed'])}/{num(cv['boundary_checks'])} biên phiên bản thật.")],
           0.9, yb + 0.1, SW - 1.8, 1.6, size=17, gap=4)

    # 14 --------------------------------------------------------------- conclusion
    s = d.slide("5. Kết luận")
    d.text(s, [("h", "Đạt được"),
               ("b", f"Bộ dữ liệu point-in-time thật, không rò rỉ tương lai; PITRank-GBM bắt {fmt(g.loc['GBM', 'recall@5%'])} CVE sắp bị khai thác khi chỉ vá 5%."),
               ("b", f"Chạy 6 baseline trên {len(dss)} tập dữ liệu với mô hình đã khóa; có khoảng tin cậy, kiểm định, 45 unit test."),
               ("h", "Hạn chế"),
               ("b", f"Ít nhãn dương ({sp.loc['test', 'positives']} lượt test); chưa hơn CVSS và LR có ý nghĩa; kém hơn EPSS trên CVE cũ (D4)."),
               ("b", "Không có dữ liệu thiết bị theo county như bài báo gốc."),
               ("h", "Hướng phát triển"),
               ("b", "Học thêm dữ liệu CVE cũ, thêm mốc cắt khi có dữ liệu mới, thêm nguồn khai thác thật (honeypot, threat intel)."),
               ("p", "**Em xin cảm ơn thầy đã lắng nghe!**")],
           0.6, 1.1, 12.2, 6.0, size=18, gap=4)

    # Speaker notes are NOT written by default (the student asked for a deck without notes; the spoken script
    # stays in docs/KICH_BAN_THUYET_TRINH.md and output/Loi_noi_tung_slide.docx). Pass --notes to add them.
    script = ROOT / "docs" / "KICH_BAN_THUYET_TRINH.md"
    if want_notes and script.exists():
        nts = {int(m.group(1)): m.group(2).strip() for m in re.finditer(
            r"### Slide (\d+)[^\n]*\n(.*?)(?=\n### |\n---|\n## |\Z)", script.read_text(encoding="utf-8"), flags=re.S)}
        for i, sl in enumerate(d.p.slides, 1):
            if i in nts:
                sl.notes_slide.notes_text_frame.text = nts[i].replace("*", "")

    out = ROOT / "output" / "Slide_cuoi_ky_DT137.pptx"
    d.p.save(out)
    print(out, d.n, "slides")


if __name__ == "__main__":
    main()
