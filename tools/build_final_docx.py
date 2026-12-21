"""Export docs/FINAL_REPORT_DRAFT.md to output/Bao_cao_cuoi_ky_DT137.docx (Word).

    python -X utf8 tools/build_final_docx.py

Same source and cover as tools/build_final_pdf.py (edit COVER_INFO there for name / MSSV / class).
Uses Microsoft Word through PowerShell COM: imports the HTML, embeds every figure, A4,
Times New Roman 13, Word heading styles, automatic table of contents, page numbers.
Figures: every PNG that has an SVG copy in output/figures_vector (made by tools/export_vector_figures.py)
is replaced by that SVG, so the figures in the .docx are vector pictures (Word 2016/365 or newer).
Needs: pip install markdown pypdf ; Microsoft Word installed (Windows).
"""
import pathlib
import re
import subprocess
import urllib.parse
import urllib.request
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from build_final_pdf import ROOT, make_html, vector_of  # noqa: E402

OUT_DOCX = ROOT / "output" / "Bao_cao_cuoi_ky_DT137.docx"

CSS_DOCX = """
body { font-family: 'Times New Roman', serif; font-size: 13pt; line-height: 1.3; }
h1 { font-family: 'Times New Roman'; font-size: 20pt; text-align: center; }
h2 { font-family: 'Times New Roman'; font-size: 16pt; }
h3 { font-family: 'Times New Roman'; font-size: 14pt; }
table { border-collapse: collapse; width: 100%; font-size: 10pt; }
th, td { border: 1px solid #888; padding: 2px 4px; vertical-align: top; font-size: 10pt; }
th { background: #e8eef7; }
p > em:only-child { display: block; text-align: center; font-size: 11pt; }
blockquote { border-left: 3px solid #c66; padding: 4px 10px; background: #fff6f6; }
code { font-family: Consolas, monospace; font-size: 10pt; }
.cover { text-align: center; }
.cover p { font-size: 14pt; text-align: center; }
.toctitle { font-size: 16pt; font-weight: bold; text-align: center; }
"""

PS = r"""
$ErrorActionPreference = 'Stop'
$html = $args[0]; $docx = $args[1]; $pdf = $args[2]
$svgList = @(Get-Content -LiteralPath $args[3] -Encoding UTF8)        # one line per <img>: SVG path or empty
$w = New-Object -ComObject Word.Application
$w.Visible = $false; $w.DisplayAlerts = 0
try {
  $d = $w.Documents.Open($html, $false, $false, $false)
  $w.ActiveWindow.View.Type = 3                                 # print layout
  $ps = $d.PageSetup
  $ps.PaperSize = 7                                              # A4
  $ps.TopMargin = 56.7; $ps.BottomMargin = 56.7; $ps.LeftMargin = 85.05; $ps.RightMargin = 56.7   # 2/2/3/2 cm
  $usable = $ps.PageWidth - $ps.LeftMargin - $ps.RightMargin
  foreach ($n in @(-1, -2, -3, -4)) {                           # Normal, Heading 1..3
    $st = $d.Styles.Item($n); $st.Font.Name = 'Times New Roman'
    if ($n -ne -1) { $st.Font.Color = 0 }
  }
  $d.Styles.Item(-1).Font.Size = 13
  $img = 0
  foreach ($s in @($d.InlineShapes)) {
    if ($s.Type -ne 3 -and $s.Type -ne 4) { continue }           # pictures only (skip horizontal lines)
    if ($s.Type -eq 4) { $s.LinkFormat.SavePictureWithDocument = $true; $s.LinkFormat.BreakLink() }
    $s.LockAspectRatio = -1
    if ($s.Width -gt $usable) { $s.Width = $usable }
    if ($s.Height -gt 360) { $s.Height = 360 }
    $img++
  }
  $vec = 0; $note = ''
  $pics = @(@($d.InlineShapes) | Where-Object { $_.Type -eq 3 })
  if ($pics.Count -ne $svgList.Count) { $note = " WARN: $($pics.Count) pictures but $($svgList.Count) <img>, PNG kept" }
  else {
    for ($i = $pics.Count - 1; $i -ge 0; $i--) {                 # last to first: earlier positions stay valid
      $svg = $svgList[$i]
      if (-not $svg) { continue }
      $s = $pics[$i]; $wid = $s.Width; $pos = $s.Range.Start
      try {
        $null = $d.InlineShapes.AddPicture($svg, $false, $true, $d.Range($pos, $pos))   # SVG goes just before the PNG
        $s.Delete()                                                                      # then the PNG is removed
        $vec++
        try {
          $p = @(@($d.InlineShapes) | Where-Object { $_.Type -ne 6 -and $_.Range.Start -eq $pos })[0]     # the new SVG picture   # size by hand: setting LockAspectRatio on an SVG shape throws "Specified cast is not valid"
          $ratio = $p.Height / $p.Width; $nw = $wid; $nh = $nw * $ratio
          if ($nh -gt 360) { $nh = 360; $nw = $nh / $ratio }
          if ([math]::Abs($p.Width - $nw) -gt 0.5) { $p.Width = [single]$nw }; if ([math]::Abs($p.Height - $nh) -gt 0.5) { $p.Height = [single]$nh }   # skip no-op sets
        } catch { $note = " WARN: SVG size not set ($svg): $($_.Exception.Message) [line $($_.InvocationInfo.ScriptLineNumber) p=$($p.Type)/$($p.Width)x$($p.Height) wid=$wid]" }
      } catch { $note = " WARN: SVG not inserted ($svg): $($_.Exception.Message)" }
    }
  }
  foreach ($t in @($d.Tables)) { $t.PreferredWidthType = 2; $t.PreferredWidth = 100; $t.Rows.AllowBreakAcrossPages = 0; $t.AllowAutoFit = $true; $t.AutoFitBehavior(1); $t.AutoFitBehavior(2) }   # autofit to contents, then to page width
  $r = $d.Content
  if ($r.Find.Execute('[[TOC]]')) { $null = $d.TablesOfContents.Add($r, $true, 2, 3) }
  $null = $d.Sections.Item(1).Footers.Item(1).PageNumbers.Add(1, $true)
  if ($d.TablesOfContents.Count -gt 0) { $d.TablesOfContents.Item(1).Update() }
  $d.SaveAs2($docx, 16)
  $d.ExportAsFixedFormat($pdf, 17)
  $pages = $d.ComputeStatistics(2)
  Write-Output "pages=$pages images=$img vector_svg=$vec$note embedded=$($d.InlineShapes.Count) tables=$($d.Tables.Count) toc=$($d.TablesOfContents.Count)"
  $d.Close(0)
} finally {
  foreach ($x in @($w.Documents)) { $x.Saved = $true }
  $w.Quit()
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($w)
}
"""


def svg_list(html):
    """For each <img> of the HTML, in order: the SVG copy to put in its place, or '' (keep the PNG)."""
    out = []
    for src in re.findall(r'<img[^>]*\ssrc="([^"]+)"', html):
        path = urllib.request.url2pathname(urllib.parse.urlparse(src).path) if src.startswith("file:") else src
        svg = vector_of(path)
        out.append(str(svg) if svg else "")
    return out


def html_to_docx(html, out_docx):
    """Convert one HTML string to .docx through Word; returns Word's summary line (pages, images, tables)."""
    out_docx = pathlib.Path(out_docx)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp = pathlib.Path(tmp)
        h = tmp / "report.html"
        h.write_text(html, encoding="utf-8")
        lst = tmp / "svg_list.txt"
        lst.write_text("\n".join(svg_list(html)) + "\n", encoding="utf-8")
        ps1 = tmp / "to_docx.ps1"
        ps1.write_text(PS, encoding="utf-8-sig")
        out_docx.parent.mkdir(parents=True, exist_ok=True)
        if out_docx.exists():
            out_docx.unlink()
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps1),
                            str(h), str(out_docx), str(tmp / "check.pdf"), str(lst)],
                           capture_output=True, text=True, timeout=600)
        if r.returncode:
            sys.exit(r.stdout + r.stderr)
        return r.stdout.strip()


def main():
    html = make_html(css=CSS_DOCX, toc_placeholder=True)
    print(f"{OUT_DOCX} : {html_to_docx(html, OUT_DOCX)}")


if __name__ == "__main__":
    main()
