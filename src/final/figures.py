"""Figures for the final report (matplotlib, Agg backend).

Every figure is written as PNG (slides, quick view) and also as vector SVG + PDF
(EXTRA_FORMATS) for the Word report: SVG is what Word/PowerPoint embed as a vector picture,
PDF is for LaTeX or printing. Same data and drawing code for all three formats.
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

EXTRA_FORMATS = ("svg", "pdf")            # vector copies written next to every PNG
plt.rcParams["svg.fonttype"] = "path"     # text as outlines: looks the same in Word on any machine
plt.rcParams["pdf.fonttype"] = 42         # TrueType in PDF: Vietnamese text stays selectable

COLORS = {"CVSS": "#8c8c8c", "EPSS": "#1f77b4", "CVSSxEPSS": "#17becf", "SH_TIERS": "#9467bd",
          "CVSS_EPSS_W": "#2ca02c", "CVSS_EPSS_EXPL_W": "#bcbd22", "LR": "#ff7f0e", "GBM": "#d62728",
          "CVSS_SNAPSHOT": "#c7c7c7", "MIDTERM_70_30_SNAPSHOT": "#aec7e8"}
LABEL = {"GBM": "PITRank-GBM (đề xuất)", "LR": "Hồi quy logistic", "CVSS_EPSS_W": "CVSS+EPSS (trọng số val)",
         "CVSS_EPSS_EXPL_W": "CVSS+EPSS+Exploit", "SH_TIERS": "Shimizu–Hashimoto tiers", "CVSSxEPSS": "CVSS×EPSS",
         "CVSS_SNAPSHOT": "CVSS snapshot (rò rỉ)", "MIDTERM_70_30_SNAPSHOT": "Giữa kỳ 70:30 (rò rỉ)"}


def _save_all(fig, path, **kw):
    """Write `path` (PNG) and the same figure in every EXTRA_FORMATS (vector)."""
    fig.savefig(path, dpi=150, **kw)
    stem = os.path.splitext(path)[0]
    for ext in EXTRA_FORMATS:
        fig.savefig(f"{stem}.{ext}", **kw)


def _save(fig, path):
    fig.tight_layout()
    _save_all(fig, path)
    plt.close(fig)


def lab(p):
    return LABEL.get(p, p)


def all_figures(run_dir, cfg, fig_dir=None):
    """Draw every figure from the CSV/NPY results of `run_dir`; fig_dir defaults to run_dir/figures."""
    res = os.path.join(run_dir, "results")
    fig_dir = fig_dir or os.path.join(run_dir, "figures")
    os.makedirs(fig_dir, exist_ok=True)
    counts = pd.read_csv(os.path.join(run_dir, "dataset", "cutoff_counts.csv"))
    pit = counts.loc[counts["panel"] == "pit"]
    budget = f"recall@{cfg['primary_budget']:.0%}"

    # 1 dataset per cutoff
    fig, ax = plt.subplots(figsize=(10, 4))
    ax.bar(pit["cutoff"], pit["main_cohort"], color="#9ecae1", label="CVE ứng viên (chưa ở KEV)")
    ax.set_ylabel("Số CVE ứng viên")
    ax.tick_params(axis="x", rotation=60)
    ax2 = ax.twinx()
    ax2.plot(pit["cutoff"], pit["pos_90"], "o-", color="#d62728", label="Dương tính (vào KEV ≤90 ngày)")
    ax2.set_ylabel("Số nhãn dương")
    sp = cfg["split"]
    for name, color in (("train", "#2ca02c"), ("validation", "#ff7f0e"), ("test", "#9467bd")):
        idx = [i for i, c in enumerate(pit["cutoff"]) if sp[name][0] <= c <= sp[name][1]]
        if idx:
            ax.axvspan(idx[0] - .4, idx[-1] + .4, color=color, alpha=.08)
            ax.text((idx[0] + idx[-1]) / 2, ax.get_ylim()[1] * .95, name, ha="center", color=color)
    fig.legend(loc="upper left", bbox_to_anchor=(.08, .80), fontsize=8)
    ax.set_title("DT137-PIT-2025-2026: ứng viên và nhãn dương theo mốc cắt")
    _save(fig, os.path.join(fig_dir, "fig_dataset_cutoffs.png"))

    # 2 CVSS differs from snapshot
    fig, ax = plt.subplots(figsize=(10, 3.5))
    frac = pit["cvss_differs_snapshot"] / pit["rows"]
    ax.bar(pit["cutoff"], 100 * frac, color="#fdae6b")
    ax.set_ylabel("% CVE có CVSS khác snapshot")
    ax.tick_params(axis="x", rotation=60)
    ax.set_title("Rò rỉ H1: CVSS tại mốc cắt khác CVSS trong snapshot NVD 09/2026")
    _save(fig, os.path.join(fig_dir, "fig_cvss_leakage.png"))

    # 3 EDA distributions (test cohort) pos vs neg
    panel = pd.read_csv(os.path.join(run_dir, "dataset", "panel.csv.gz"),
                        usecols=["panel", "cutoff", "cvss", "epss", "kev_before", "label_90", "age_days"])
    d = panel.loc[(panel.panel == "pit") & (panel.kev_before == 0) & panel.label_90.notna()]
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.5))
    for y, color, name in ((0, "#9ecae1", "âm"), (1, "#d62728", "dương")):
        s = d.loc[d.label_90 == y]
        axes[0].hist(s["cvss"].dropna(), bins=np.arange(0, 10.6, .5), density=True, alpha=.6, color=color, label=name)
        axes[1].hist(np.log10(s["epss"].clip(lower=1e-5)), bins=40, density=True, alpha=.6, color=color, label=name)
        axes[2].hist(s["age_days"], bins=40, density=True, alpha=.6, color=color, label=name)
    axes[0].set_xlabel("CVSS tại mốc cắt")
    axes[1].set_xlabel("log10(EPSS)")
    axes[2].set_xlabel("Tuổi CVE (ngày)")
    for a in axes:
        a.legend(fontsize=8)
    fig.suptitle("Phân bố đặc trưng theo nhãn (mọi mốc cắt có nhãn 90 ngày)")
    _save(fig, os.path.join(fig_dir, "fig_eda_distributions.png"))
    del panel, d

    # 4 main results with CIs
    t = pd.read_csv(os.path.join(res, "test_metrics.csv"))
    t = t.sort_values(budget)
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
    for ax, metric in zip(axes, (budget, "ap")):
        y = np.arange(len(t))
        ax.barh(y, t[metric], xerr=[t[metric] - t[metric + "_lo"], t[metric + "_hi"] - t[metric]],
                color=[COLORS.get(p, "#777") for p in t["policy"]], capsize=3)
        ax.set_yticks(y, [lab(p) for p in t["policy"]], fontsize=8)
        ax.set_xlabel(f"{metric} (tập test, KTC 95% bootstrap)")
    fig.suptitle("So sánh chính sách trên tập test (đã đóng băng trên validation)")
    _save(fig, os.path.join(fig_dir, "fig_test_results.png"))

    # 5 stability across cutoffs
    st = pd.read_csv(os.path.join(res, "stability_cutoffs.csv")).dropna(subset=["policy"])
    fig, ax = plt.subplots(figsize=(11, 4))
    for p, g in st.groupby("policy"):
        g = g.sort_values("cutoff")
        ax.plot(g["cutoff"], g[budget], "o-", ms=3, color=COLORS.get(p, "#777"), label=lab(p),
                lw=2.2 if p == "GBM" else 1)
    ax.tick_params(axis="x", rotation=60)
    ax.set_ylabel(budget)
    ax.legend(fontsize=7, ncol=4)
    ax.set_title("Ổn định theo mốc cắt (mô hình học: điểm ở train là in-sample)")
    _save(fig, os.path.join(fig_dir, "fig_stability_cutoffs.png"))

    # 6 seed boxplots
    sd = pd.read_csv(os.path.join(res, "seed_stability.csv"))
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.5))
    for ax, metric in zip(axes, (budget, "ap")):
        ax.boxplot([sd.loc[sd.model == m, metric] for m in ("LR", "GBM")], tick_labels=["LR", "GBM"])
        ax.set_title(metric)
    fig.suptitle(f"Biến thiên theo seed ({sd.seed.nunique()} seed, tập test)")
    _save(fig, os.path.join(fig_dir, "fig_seed_boxplot.png"))

    # 7 ablation
    ab = pd.read_csv(os.path.join(res, "ablation.csv"))
    fig, ax = plt.subplots(figsize=(8, 3.8))
    groups = list(ab["removed_group"].unique())
    x = np.arange(len(groups))
    for i, m in enumerate(("LR", "GBM")):
        v = ab.loc[ab.model == m].set_index("removed_group").loc[groups, budget]
        ax.bar(x + (i - .5) * .38, v, .38, label=m, color=COLORS[m])
    ax.set_xticks(x, ["bỏ " + g if g != "(none)" else "đủ đặc trưng" for g in groups], rotation=20)
    ax.set_ylabel(budget)
    ax.legend()
    ax.set_title("Ablation: bỏ từng nhóm đặc trưng")
    _save(fig, os.path.join(fig_dir, "fig_ablation.png"))

    # 8 reliability
    rb = pd.read_csv(os.path.join(res, "reliability_bins.csv"))
    cal = pd.read_csv(os.path.join(res, "calibration.csv")).set_index("model")
    rb = rb.loc[rb["strategy"] == "equal_frequency"]
    fig, ax = plt.subplots(figsize=(5.5, 5))
    ax.plot([1e-6, 1], [1e-6, 1], "k--", lw=1)
    for m, g in rb.groupby("model"):
        ax.plot(g["mean_pred"].clip(lower=1e-6), g["obs_rate"].clip(lower=1e-6), "o-",
                label=f"{m} (ECE {cal.loc[m, 'ece']:.4f}; aECE {cal.loc[m, 'ece_adaptive']:.4f})")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(1e-6, 1)
    ax.set_ylim(5e-7, 1)
    ax.set_xlabel("Xác suất dự đoán (trung bình mỗi thập phân vị)")
    ax.set_ylabel("Tỉ lệ vào KEV quan sát (0 vẽ ở 1e-6)")
    ax.legend(fontsize=7)
    ax.set_title("Đồ thị tin cậy, 10 nhóm cùng tần suất (test)")
    _save(fig, os.path.join(fig_dir, "fig_reliability.png"))

    # 9 decision curve
    dc = pd.read_csv(os.path.join(res, "decision_curve.csv"))
    fig, ax = plt.subplots(figsize=(7, 4))
    for m, g in dc.groupby("model"):
        ax.plot(g["threshold"], g["net_benefit"], label=m)
    g0 = dc.loc[dc.model == dc.model.iloc[0]]
    ax.plot(g0["threshold"], g0["treat_all"], "k:", label="Xử lý tất cả")
    ax.axhline(0, color="k", lw=.8, label="Không xử lý")
    ax.set_ylim(-0.0005, max(dc["net_benefit"].max() * 1.2, 1e-4))
    ax.set_xlabel("Ngưỡng xác suất")
    ax.set_ylabel("Net benefit")
    ax.legend(fontsize=8)
    ax.set_title("Decision curve (test)")
    _save(fig, os.path.join(fig_dir, "fig_decision_curve.png"))

    # 10 confusion matrix at tau*
    op = pd.read_csv(os.path.join(res, "operating_point_tau.csv")).set_index("policy")
    r = op.loc["GBM"]
    cm = np.array([[r.tp, r.fn], [r.fp, r.tn]])
    fig, ax = plt.subplots(figsize=(4.2, 3.6))
    ax.imshow(np.log10(cm + 1), cmap="Blues")
    for (i, j), v in np.ndenumerate(cm):
        ax.text(j, i, f"{int(v):,}", ha="center", va="center", fontsize=11)
    ax.set_xticks([0, 1], ["Dự đoán ưu tiên", "Không ưu tiên"])
    ax.set_yticks([0, 1], ["Vào KEV", "Không vào KEV"])
    ax.set_title(f"Ma trận nhầm lẫn PITRank-GBM tại τ*\n(τ* chọn trên validation cho ngân sách {cfg['primary_budget']:.0%})",
                 fontsize=9)
    _save(fig, os.path.join(fig_dir, "fig_confusion_tau.png"))

    # 11 SHAP
    if os.path.exists(os.path.join(res, "shap_values.npy")):
        try:
            import shap
            sv = np.load(os.path.join(res, "shap_values.npy"))
            X = np.load(os.path.join(res, "shap_X.npy"))
            import json
            feats = json.load(open(os.path.join(res, "frozen_params.json"), encoding="utf-8"))["features"]
            plt.figure()
            shap.summary_plot(sv, X, feature_names=feats, show=False, max_display=15)
            plt.title("SHAP – PITRank-GBM (test)")
            _save_all(plt.gcf(), os.path.join(fig_dir, "fig_shap_summary.png"), bbox_inches="tight")
            plt.close("all")
        except Exception as e:  # pragma: no cover
            print("SHAP figure skipped:", e)

    # 12 vendor risk histogram
    vr = os.path.join(res, "vendor_risk.csv")
    if os.path.exists(vr):
        v = pd.read_csv(vr)
        summ = pd.read_csv(os.path.join(res, "vendor_risk_summary.csv"))
        s = summ.loc[(summ.unit == "vendor") & (summ.min_cves_per_unit == 1)].iloc[0]
        fig, ax = plt.subplots(figsize=(7, 4))
        ax.hist(v["risk"], bins=60, color="#6baed6")
        ax.axvline(s.mean_risk, color="#d62728", label=f"mean {s.mean_risk:.3f}")
        ax.axvline(s.median_risk, color="#ff7f0e", ls="--", label=f"median {s.median_risk:.4f}")
        ax.axvline(cfg["paper_fig21"]["mean"], color="k", ls=":", label=f"bài báo mean {cfg['paper_fig21']['mean']}")
        ax.set_yscale("log")
        ax.set_xlabel("Rủi ro = mean CVSS × mean EPSS (theo vendor)")
        ax.set_ylabel("Số vendor")
        ax.legend(fontsize=8)
        ax.set_title("Thay thế Fig. 21 (county → vendor CPE)")
        _save(fig, os.path.join(fig_dir, "fig_vendor_risk.png"))

    architecture(os.path.join(fig_dir, "fig_architecture.png"))
    return sorted(os.listdir(fig_dir))


def architecture(path):
    fig, ax = plt.subplots(figsize=(12, 5.2))
    ax.axis("off")

    def box(x, y, w, h, text, color):
        ax.add_patch(matplotlib.patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02", fc=color, ec="#333"))
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=8.5, wrap=True)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", lw=1.3))

    src = [("NVD CVE Change History\n(phát lại tới mốc T)", .80), ("EPSS snapshot ngày T\n(+ tháng trước)", .62),
           ("Exploit-DB / Metasploit\n(chỉ bằng chứng < T)", .44), ("CISA KEV\n(dateAdded)", .26),
           ("NVD snapshot 09/2026\n(chỉ đo rò rỉ, CPE vendor)", .08)]
    for t, y in src:
        box(.0, y, .2, .13, t, "#deebf7")
    box(.27, .40, .17, .35, "Bộ dựng point-in-time\nmỗi CVE × mốc T\n\nloại: rejected, thiếu EPSS,\nđã ở KEV trước T", "#fee6ce")
    for _, y in src[:3]:
        arrow(.2, y + .065, .27, .58)
    arrow(.2, .325, .27, .45)
    box(.27, .05, .17, .22, "Nhãn: vào KEV trong\n[T, T+90 ngày)\n(180 ngày: độ nhạy)", "#fcbba1")
    arrow(.2, .32, .27, .2)
    feats = ["CVSS (điểm, phiên bản,\nAV/AC/PR/UI, nguồn NVD)", "EPSS (xác suất,\npercentile, Δ tháng)",
             "Exploit (EDB, MSF,\nref 'Exploit' của NVD)", "Meta (tuổi, số ref,\nđã phân tích NVD)"]
    for i, t in enumerate(feats):
        box(.50, .78 - i * .22, .17, .15, t, "#e5f5e0")
        arrow(.44, .58, .50, .855 - i * .22)
    box(.73, .52, .12, .3, "Gradient Boosting\n(HistGBM)\nhạ mẫu âm theo seed\n+ hiệu chỉnh prior\n10 seed → trung bình", "#fdd0a2")
    box(.73, .14, .12, .3, "Đóng băng trên\nvalidation:\nsiêu tham số,\ntrọng số, τ*", "#dadaeb")
    for i in range(4):
        arrow(.67, .855 - i * .22, .73, .67)
    arrow(.79, .44, .79, .52)
    box(.875, .40, .115, .3, "Xếp hạng CVE\nngân sách 1/5/10%\nTop-K, P(KEV)\nSHAP giải thích", "#c7e9c0")
    arrow(.85, .67, .875, .55)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.set_title("Kiến trúc PITRank: dữ liệu điểm-thời-gian → đặc trưng → mô hình → xếp hạng ưu tiên vá")
    _save(fig, path)
