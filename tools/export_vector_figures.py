"""Re-draw every figure of the report as vector SVG + PDF (and PNG) into output/figures_vector/.

    python -X utf8 tools/export_vector_figures.py
    python -X utf8 tools/export_vector_figures.py --run experiments/final_20261206T061148Z --cross experiments/cross_dataset_20261207T072426Z

Nothing is re-computed: the figures are drawn from the saved CSV/NPY results of the official run,
so every number stays identical. The run folders are not touched (their checksums in run_manifest.json
stay valid). tools/build_final_docx.py and build_final_pdf.py then use the SVG files from this folder.

Needs: matplotlib, pandas, numpy, shap (same as src/final/run_final.py).
"""
import argparse
import json
import os
import pathlib
import sys

import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "final"))
import figures  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402  (figures already selected the Agg backend)

OUT = ROOT / "output" / "figures_vector"


def cve_kev_per_year(run, out_png):
    """CVE published per NVD yearly feed and CVEs added to CISA KEV per year (Figure 1 of the report)."""
    audit = json.load(open(run / "dataset" / "data_audit.json", encoding="utf-8"))
    feeds = {int(f["file"].split("nvdcve-2.0-")[1][:4]): f["totalResults"] for f in audit["snapshot"]["feeds"]}
    kev = pd.read_csv(ROOT / "data" / "extra" / "kev-data" / "known_exploited_vulnerabilities.csv")
    added = pd.to_datetime(kev["dateAdded"]).dt.year.value_counts()
    years = sorted(feeds)
    labels = [str(y) + ("*" if y == years[-1] else "") for y in years]
    colors = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728"]
    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(labels, [feeds[y] for y in years], width=0.6, color=colors[:len(years)])
    for b, y in zip(bars, years):
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 600, f"{feeds[y]:,} CVE".replace(",", "."),
                ha="center", va="bottom", fontsize=12)
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() / 2, f"KEV: {int(added.get(y, 0))}",
                ha="center", va="center", fontsize=12, color="white", fontweight="bold")
    ax.set_ylim(0, 70000)
    ax.set_ylabel("Số CVE (NVD)")
    ax.set_xlabel(f"Năm (* {years[-1]}: NVD đến 24/09, KEV đến {pd.to_datetime(kev['dateAdded']).max():%d/%m})")
    ax.set_title("Số CVE công bố mỗi năm và số CVE vào CISA KEV", color="#444")
    ax.grid(axis="y", alpha=0.3)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    figures._save(fig, str(out_png))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="experiments/final_20261206T061148Z")
    ap.add_argument("--cross", default="experiments/cross_dataset_20261207T072426Z")
    a = ap.parse_args()
    run, cross = ROOT / a.run, ROOT / a.cross
    OUT.mkdir(parents=True, exist_ok=True)
    cfg = json.load(open(run / "config_final.used.json", encoding="utf-8"))

    figures.all_figures(str(run), cfg, fig_dir=str(OUT))
    sys.path.insert(0, str(ROOT / "src" / "final"))
    import cross_dataset
    cross_dataset.plot_cross_dataset(pd.read_csv(cross / "cross_dataset_metrics.csv"), str(OUT / "fig_cross_dataset.png"))
    cve_kev_per_year(run, OUT / "fig_cve_kev_per_year.png")

    svg = sorted(p.name for p in OUT.glob("*.svg"))
    print(f"{OUT}: {len(svg)} SVG, {len(list(OUT.glob('*.pdf')))} PDF")
    for n in svg:
        print("  ", n)


if __name__ == "__main__":
    main()
