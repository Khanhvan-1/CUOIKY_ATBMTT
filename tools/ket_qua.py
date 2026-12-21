"""Read the supplied paper and DT137 output to produce a demo with real inputs."""
import csv
import hashlib
from pathlib import Path
from statistics import fmean

from pypdf import PdfReader


ROOT = Path(__file__).resolve().parents[1]
FIG5_HASH = "a2efa8014d799dca4ee08cf53065c50b660ab4c27d41c64063c00857ded5bfaa"


def figure5_counts(pdf):
    # The pixel calibration below applies to the supplied Oxford PDF only.
    for embedded in PdfReader(pdf).pages[7].images:
        if hashlib.sha256(embedded.data).hexdigest() == FIG5_HASH:
            gray = embedded.image.convert("L")
            break
    else:
        raise ValueError("Khong tim thay dung anh Hinh 5 da hieu chuan.")

    # Axis ticks: x=154..877 represents 0..5000 ports, y=313..86 is 0..10 states.
    # Sample the middle of each 200-port bin; a dark top edge encloses gray fill.
    counts = []
    for index in range(25):
        x = round(154 + (index + 0.5) * (877 - 154) / 25)
        top = next((y for y in range(70, 312) if gray.getpixel((x, y)) < 175
                    and 180 < gray.getpixel((x, y + 4)) < 235), None)
        counts.append(0 if top is None else round((313 - top) * 10 / (313 - 86)))
    if sum(counts) != 50:
        raise ValueError("So bang doc duoc tu hinh khong bang 50.")
    return sum(counts[:5]), sum(counts[5:])


def project_scores(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    severity = fmean(float(row["cvss"]) for row in rows)
    probability = fmean(float(row["epss_17_06"]) for row in rows)
    return len(rows), severity, probability


def main():
    count, severity, probability = project_scores(ROOT / "experiments/final_run/candidates.csv")
    lower, upper = figure5_counts(ROOT.parent / "tyae032.pdf")
    lines = [
        "DT137 | Điểm tính trên toàn bộ tập CVE",
        f"Số CVE: {count:,}",
        f"CVSS trung bình: {severity:.6f}; xác suất EPSS trung bình: {probability:.8f}",
        f"Tích hai trung bình trên toàn tập: {severity * probability:.9f} / 10",
        "Nguồn: experiments/final_run/candidates.csv. Đơn vị tính: toàn tập CVE.",
        "",
        "Hình 21 | Điểm trung bình của 1.003 hạt, bài báo trang 17: 0,586 / 10",
        "Sai lệch tái lập: chưa xác định vì thiếu ánh xạ hạt–CVE và điểm lịch sử của mẫu gốc.",
        "",
        "Hình 5 | Kiểm tra số bang theo số cổng mở",
        "Code đo chiều cao từng cột trong Hình 5 (trang 8), rồi đối chiếu mô tả ở trang 7.",
    ]
    for label, observed, published in [("Nhóm dưới mốc 1.000", lower, 27),
                                       ("Nhóm trên mốc 1.000", upper, 23)]:
        diff = 100 * abs(observed - published) / published
        lines.append(f"{label}: code {observed} bang, tác giả {published} bang, lệch {diff:.2f}%.")
    output = ROOT / "output/ket_qua_doi_chieu.txt"
    output.parent.mkdir(exist_ok=True)
    report = "\n".join(lines) + "\n"
    output.write_text(report, encoding="utf-8-sig")
    print(report)
    print(f"Đã lưu: {output}")


if __name__ == "__main__":
    main()
