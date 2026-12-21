"""Markdown trong docs/ -> Word (cần Microsoft Word).

    python -X utf8 tools/build_nguon_goc_docx.py                      # docs/NGUON_GOC_SO_LIEU.md -> output/Nguon_goc_so_lieu.docx
    python -X utf8 tools/build_nguon_goc_docx.py --kich-ban           # docs/KICH_BAN_THUYET_TRINH.md -> output/Kich_ban_thuyet_trinh.docx
    python -X utf8 tools/build_nguon_goc_docx.py --nguon-du-lieu      # docs/NGUON_DU_LIEU.md -> output/Nguon_du_lieu_va_link.docx
"""
import pathlib
import re
import sys

import markdown

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from build_final_docx import html_to_docx  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "docs" / "NGUON_GOC_SO_LIEU.md"
OUT = ROOT / "output" / "Nguon_goc_so_lieu.docx"
CSS = """
body { font-family: 'Times New Roman', serif; font-size: 12pt; line-height: 1.2; }
h1 { font-family: 'Times New Roman'; font-size: 17pt; text-align: center; }
h2 { font-family: 'Times New Roman'; font-size: 14pt; }
h3 { font-family: 'Times New Roman'; font-size: 12.5pt; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid #888; padding: 2px 4px; vertical-align: top; font-size: 10pt; }
th { background: #e8eef7; }
code { font-family: Consolas, monospace; font-size: 9.5pt; }
li { margin-bottom: 2px; }
"""


def main():
    src, out = SRC, OUT
    if "--kich-ban" in sys.argv:
        src, out = ROOT / "docs" / "KICH_BAN_THUYET_TRINH.md", ROOT / "output" / "Kich_ban_thuyet_trinh.docx"
    if "--nguon-du-lieu" in sys.argv:
        src, out = ROOT / "docs" / "NGUON_DU_LIEU.md", ROOT / "output" / "Nguon_du_lieu_va_link.docx"
    text = src.read_text(encoding="utf-8")
    body = markdown.markdown(text, extensions=["tables", "sane_lists", "nl2br"])
    body = re.sub(r'(?<![">])(https?://[^\s<]+[^\s<.,;)])', r'<a href="\1">\1</a>', body)
    html = (f"<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'><title>DT137</title>"
            f"<style>{CSS}</style></head><body>{body}</body></html>")
    print(f"{out} : {html_to_docx(html, out)}")


if __name__ == "__main__":
    main()
