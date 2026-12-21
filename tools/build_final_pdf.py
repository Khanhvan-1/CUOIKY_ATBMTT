"""Export docs/FINAL_REPORT_DRAFT.md to output/Bao_cao_cuoi_ky_DT137.pdf (HTML + Edge/Chrome headless).

    python -X utf8 tools/build_final_pdf.py
Needs: pip install markdown pypdf ; Microsoft Edge or Google Chrome installed.
"""
import os
import pathlib
import re
import subprocess
import sys

import markdown
from pypdf import PdfReader

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "docs" / "FINAL_REPORT_DRAFT.md"
OUT_HTML = ROOT / "output" / "Bao_cao_cuoi_ky_DT137.html"
OUT_PDF = ROOT / "output" / "Bao_cao_cuoi_ky_DT137.pdf"
VECTOR_DIR = ROOT / "output" / "figures_vector"   # SVG/PDF copies of the figures (tools/export_vector_figures.py)
BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"]

CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: 'Times New Roman', serif; font-size: 11.5pt; line-height: 1.38; color: #111; }
h1 { font-size: 19pt; text-align: center; margin: 0 0 10px; }
h2 { font-size: 15pt; border-bottom: 1px solid #999; margin-top: 22px; page-break-after: avoid; }
h3 { font-size: 12.5pt; margin-top: 14px; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; font-size: 9pt; margin: 8px 0; page-break-inside: auto; }
th, td { border: 1px solid #888; padding: 3px 4px; vertical-align: top; }
th { background: #e8eef7; }
tr { page-break-inside: avoid; }
img { max-width: 100%; max-height: 105mm; display: block; margin: 8px auto 2px; }
p > em:only-child { display: block; text-align: center; font-size: 9.5pt; color: #444; }
blockquote { border-left: 3px solid #c66; margin: 8px 0; padding: 4px 10px; background: #fff6f6; font-size: 10pt; }
code { font-family: Consolas, monospace; font-size: 9pt; }
.cover { text-align: center; page-break-after: always; padding-top: 30mm; }
.cover h1 { font-size: 22pt; }
.cover p { font-size: 13pt; margin: 6px; }
"""


COVER_INFO = {  # thông tin trang bìa, dùng chung cho PDF, Word và slide (lấy từ slide giữa kỳ của sinh viên)
    "school": "TRƯỜNG ĐẠI HỌC TÀI NGUYÊN VÀ MÔI TRƯỜNG TP.HCM",
    "school_short": "ĐẠI HỌC TÀI NGUYÊN VÀ MÔI TRƯỜNG TP.HCM",
    "faculty": "Khoa Công nghệ Thông tin",
    "course": "An toàn và bảo mật hệ thống thông tin",
    "lecturer": "ThS. Phạm Trọng Huynh",
    "student": "Nguyễn Hưng Văn Khánh", "student_id": "1150080021", "class": "11-THMT",
    "place_date": "TP.HCM, 12/2026",
}


def vector_of(path):
    """SVG copy of a figure in output/figures_vector (same file stem), or None if it was not exported."""
    svg = VECTOR_DIR / (pathlib.Path(path).stem + ".svg")
    return svg if svg.exists() else None


def make_html(css=CSS, toc_placeholder=False, use_svg=False):
    """Markdown report -> one HTML string (cover + body). Shared by the PDF and the Word builder.
    use_svg=True points every figure that has an SVG copy to that copy (vector figures in the PDF)."""
    text = SRC.read_text(encoding="utf-8")
    title = text.splitlines()[0].lstrip("# ").strip()
    body = "\n".join(text.splitlines()[1:])
    html_body = markdown.markdown(body, extensions=["tables", "sane_lists"])

    def fix(m):  # make image paths absolute file URLs
        p = (SRC.parent / m.group(1)).resolve()
        if use_svg and vector_of(p):
            p = vector_of(p)
        return f'src="{p.as_uri()}"'
    html_body = re.sub(r'src="([^"]+)"', fix, html_body)
    # clickable DOI / URL links
    html_body = re.sub(r'(?<![">])(https?://[^\s<]+[^\s<.,;)])', r'<a href="\1">\1</a>', html_body)
    c = COVER_INFO
    logo = (ROOT / "tools" / "assets" / "logo_truong.png").as_uri()
    cover = (f'<div class="cover"><p><img src="{logo}" style="width:32mm;height:32mm;margin:0 auto"></p><p><b>{c["school"]}</b></p><p><b>{c["faculty"].upper()}</b></p><p>Môn: {c["course"]}</p>'
             f'<br><h1>{title}</h1><br><p>Báo cáo cuối kỳ – Đề tài DT137</p><br>'
             f'<p>Giảng viên: {c["lecturer"]}</p><p>Sinh viên: {c["student"]} MSSV: {c["student_id"]} Lớp: {c["class"]}</p>'
             f'<p>{c["place_date"]}</p></div>')
    toc = ('<p class="toctitle" style="page-break-before:always">MỤC LỤC</p><p>[[TOC]]</p>'
           if toc_placeholder else "")
    if toc_placeholder:
        html_body = html_body.replace("<h2>", '<h2 style="page-break-before:always">', 1)
    return (f"<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'><title>{title}</title>"
            f"<style>{css}</style></head><body>{cover}{toc}{html_body}</body></html>")


def main():
    html = make_html(use_svg=True)
    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(html, encoding="utf-8")
    browser = next((b for b in BROWSERS if os.path.exists(b)), None)
    if not browser:
        sys.exit("Edge/Chrome not found; open the HTML and print to PDF manually.")
    subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={OUT_PDF}", OUT_HTML.as_uri()], check=True, timeout=180)
    pages = len(PdfReader(str(OUT_PDF)).pages)
    OUT_HTML.unlink(missing_ok=True)  # intermediate file only
    print(f"{OUT_PDF} : {pages} pages (cover included)")


if __name__ == "__main__":
    main()
