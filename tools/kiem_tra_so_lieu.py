"""In lại các con số chính của báo cáo/slide, đọc trực tiếp từ file kết quả (để trả lời "số này lấy ở đâu").

    python -X utf8 tools/kiem_tra_so_lieu.py [--run experiments/final_20261206T061148Z]

Mỗi dòng in: con số  <-  file nguồn. Không tính lại mô hình, chỉ đọc kết quả đã lưu
(riêng tỉ lệ 17,6% được đếm lại từ dataset/panel.csv.gz, mất ~20 giây).
"""
import argparse
import json
import pathlib

import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]


def show(label, value, src):
    print(f"{label:<58} {value:<28} <- {src}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="experiments/final_20261206T061148Z")
    a = ap.parse_args()
    run = ROOT / a.run
    res, ds = run / "results", run / "dataset"
    audit = json.load(open(ds / "data_audit.json", encoding="utf-8"))
    rv = audit["replay_vs_snapshot_validation"]

    print("== Dữ liệu (Bảng 3, 4, 5) ==")
    show("Sự kiện NVD Change History", f"{sum(w['total_events'] for w in audit['history_windows']):,}", "dataset/data_audit.json: history_windows")
    show("Số file lịch sử NVD dùng", audit["history_files_used"], "dataset/data_audit.json")
    for f in audit["snapshot"]["feeds"]:
        show(f"CVE trong feed {pathlib.Path(f['file']).name}", f["totalResults"], "dataset/data_audit.json: snapshot.feeds")
    show("CVE trong CISA KEV", audit["kev_entries"], "dataset/data_audit.json: kev_entries")
    show("CVE có exploit Exploit-DB / Metasploit", f"{audit['exploitdb_cves']} / {audit['metasploit_cves']}", "dataset/data_audit.json")
    show("CVE trong quần thể point-in-time", audit["universe_size_final"], "dataset/data_audit.json: universe_size_final")
    show("Phát lại khớp CVSS snapshot", f"{rv['same_score']}/{rv['compared']} = {rv['same_score'] / rv['compared']:.2%}", "dataset/data_audit.json: replay_vs_snapshot_validation")
    sp = pd.read_csv(res / "split_summary.csv").set_index("split")
    for k in ("train", "validation", "test"):
        show(f"Tập {k}: dòng / lượt dương / CVE dương", f"{sp.loc[k, 'rows']} / {sp.loc[k, 'positives']} / {sp.loc[k, 'unique_positive_cves']}", "results/split_summary.csv")
    cc = pd.read_csv(ds / "cutoff_counts.csv")
    show("Số mốc cắt panel pit", (cc.panel == "pit").sum(), "dataset/cutoff_counts.csv")
    pan = pd.read_csv(ds / "panel.csv.gz", usecols=["panel", "snap_cvss", "cvss_differs_snapshot", "label_90", "kev_before", "epss"])
    pos = pan[(pan.panel == "pit") & (pan.label_90 == 1) & (pan.kev_before == 0) & pan.epss.notna() & pan.snap_cvss.notna()]
    show("Nhãn dương có CVSS tại mốc khác snapshot", f"{int(pos.cvss_differs_snapshot.sum())}/{len(pos)} = {pos.cvss_differs_snapshot.mean():.1%}", "dataset/panel.csv.gz (đếm lại)")

    print("\n== Kết quả test (Bảng 6, 7, 8, 9) ==")
    t = pd.read_csv(res / "test_metrics.csv").set_index("policy")
    for p in t.index:
        show(f"Recall@5% {p}", f"{t.loc[p, 'recall@5%']:.3f} [{t.loc[p, 'recall@5%_lo']:.3f}; {t.loc[p, 'recall@5%_hi']:.3f}]", "results/test_metrics.csv")
    mc = pd.read_csv(res / "mcnemar_holm.csv")
    for _, r in mc.iterrows():
        show(f"McNemar {r['comparison']}", f"p={r['p_exact']:.4f}, Holm={r['p_holm']:.3f}", "results/mcnemar_holm.csv")
    tb = pd.read_csv(res / "tie_bounds.csv").groupby("policy")[["recall@5%_min", "recall@5%_max"]].mean()
    for p in ("CVSS", "SH_TIERS"):
        show(f"Cận hòa điểm Recall@5% {p}", f"{tb.loc[p, 'recall@5%_min']:.3f} – {tb.loc[p, 'recall@5%_max']:.3f}", "results/tie_bounds.csv")
    op = pd.read_csv(res / "operating_point_tau.csv").set_index("policy")
    o = op.loc["GBM"]
    show("GBM tại τ*: TP/FN/FP/TN", f"{int(o['tp'])}/{int(o['fn'])}/{int(o['fp'])}/{int(o['tn'])}", "results/operating_point_tau.csv")
    show("GBM tại τ*: tỉ lệ đánh dấu", f"{o['flagged_frac']:.1%}", "results/operating_point_tau.csv")

    print("\n== Ổn định, ablation, hiệu chuẩn, SHAP, 4 tập dữ liệu ==")
    sd = pd.read_csv(res / "seed_stability.csv").groupby("model")["recall@5%"].agg(["mean", "std"])
    for m in sd.index:
        show(f"10 seed {m}", f"{sd.loc[m, 'mean']:.3f} ± {sd.loc[m, 'std']:.3f}", "results/seed_stability.csv")
    st = pd.read_csv(res / "stability_cutoffs.csv")
    show("GBM in-sample trên train", f"{st[(st.policy == 'GBM') & (st.split == 'train')]['recall@5%'].mean():.3f}", "results/stability_cutoffs.csv")
    cal = pd.read_csv(res / "calibration.csv").set_index("model")
    for m in cal.index:
        show(f"ECE {m}", f"{cal.loc[m, 'ece']:.5f}", "results/calibration.csv")
    ab = pd.read_csv(res / "ablation.csv")
    for _, r in ab[ab.model == "GBM"].iterrows():
        show(f"Ablation GBM bỏ {r['removed_group']}", f"{r['recall@5%']:.3f}", "results/ablation.csv")
    sh = pd.read_csv(res / "shap_importance.csv").head(4)
    show("SHAP top 4", ", ".join(sh.feature), "results/shap_importance.csv")
    pv = pd.read_csv(res / "cvss_source_sensitivity.csv")
    for _, r in pv.iterrows():
        show(f"CVSS nguồn: {r['variant']}", f"{r['recall@5%']:.3f}", "results/cvss_source_sensitivity.csv")
    b = pd.read_csv(res / "benchmark_datasets.csv")
    for _, r in b[b.policy.isin(["GBM", "CVSS", "EPSS"])].iterrows():
        show(f"{r['dataset'][:40]} {r['policy']}", f"{r['recall@5%']:.3f} (dương {r['positives']})", "results/benchmark_datasets.csv")
    vr = pd.read_csv(res / "vendor_risk_summary.csv")
    print(vr.to_string(index=False))
    print("   <- results/vendor_risk_summary.csv ; số của bài báo (0,586 / 0,0817) lấy từ Fig. 21 bài tyae032, ghi ở config_final.json: paper_fig21")


if __name__ == "__main__":
    main()
