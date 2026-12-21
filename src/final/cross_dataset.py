"""Cross-dataset evaluation of DT137 (đánh giá trên nhiều tập dữ liệu).

    python -X utf8 src/final/cross_dataset.py [--run experiments/final_X] [--boot 2000]

Baselines = the ranking models (CVSS, EPSS, CVSS×EPSS of the base paper, KEV→EPSS→CVSS tiers, CVSS+EPSS+Exploit,
logistic regression) and the proposed PITRank-GBM. Everything is frozen from the official run: weights,
hyper-parameters and seeds are read from results/frozen_params.json, models are refit on the same train cutoffs
(deterministic seeds -> identical to the official run, checked on D1). Nothing is tuned on D2-D5.

Datasets (all real public data, see the report section "Đánh giá trên nhiều tập dữ liệu"):
  D1  DT137-PIT test cutoffs 2026-06..09, label = enters CISA KEV within 90 days            (main dataset)
  D2  DT137-PIT cutoffs 2026-04..06, label = enters KEV within 180 days                     (other period + label)
  D3  midterm cohort 2026-06-17 (the midterm dataset), label = KEV after cutoff              (midterm dataset)
  D4  CVEs published 2023-2024 (NVD 2023/2024 feeds) at the test cutoffs, KEV 90 days      (disjoint CVE population)
  D5  DT137-PIT test cutoffs 2026-06..08, CVEs with no exploit evidence at T,
      label = a public exploit appears on Exploit-DB within 90 days                          (different ground truth)
Output: experiments/cross_dataset_<UTC>/ cross_dataset_metrics.csv, cross_dataset_mcnemar.csv,
        cross_dataset_datasets.csv, fig_cross_dataset.png, summary.json
"""
import argparse
import glob
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.dirname(os.path.dirname(HERE))

import evaluate_final as E  # noqa: E402
import metrics_final as M  # noqa: E402
import pit_build as P  # noqa: E402

POLICIES = ["CVSS", "EPSS", "CVSSxEPSS", "SH_TIERS", "CVSS_EPSS_EXPL_W", "LR", "GBM"]
PORTABLE = ["cvss", "has_cvss", "cvss_v4", "av_network", "ac_low", "pr_none", "ui_none",
            "epss", "epss_pct", "epss_delta", "edb_before", "msf_before"]


def plot_cross_dataset(met, png_path, extra_formats=("svg", "pdf")):
    """Recall@5% of the 5 main models on D1-D5 (from cross_dataset_metrics.csv).
    Writes png_path and a vector copy for each extra format (SVG for Word, PDF for print)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams["font.family"] = "Times New Roman"
    plt.rcParams["svg.fonttype"] = "path"
    plt.rcParams["pdf.fonttype"] = 42
    show = [("CVSS", "CVSS", "#c9daf0"), ("EPSS", "EPSS", "#a9c8ee"), ("CVSSxEPSS", "CVSS×EPSS (bài báo gốc)", "#7fb0e8"),
            ("LR", "Hồi quy logistic", "#5b97e0"), ("GBM", "PITRank-GBM (đề xuất)", "#1f5fbf")]
    pv = met.pivot(index="dataset", columns="policy", values="recall@5%")
    x = np.arange(len(pv))
    fig, ax = plt.subplots(figsize=(11, 5.0), dpi=200)
    for k, (p, lab, col) in enumerate(show):
        bars = ax.bar(x + (k - 2) * 0.16, pv[p].values, 0.16, label=lab, color=col)
        if p == "GBM":
            for bb, v in zip(bars, pv[p].values):
                ax.text(bb.get_x() + bb.get_width() / 2, v + 0.01, f"{v:.3f}".replace(".", ","), ha="center", fontsize=11, fontweight="bold")
    ax.set_xticks(x, list(pv.index), fontsize=12)
    ax.set_ylabel("Recall@5%", fontsize=13)
    ax.set_ylim(0, max(0.8, float(pv.max().max()) + 0.12))
    ax.legend(fontsize=11, ncol=3, frameon=False, loc="upper left")
    ax.grid(axis="y", alpha=0.3)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(png_path)
    for ext in extra_formats:
        fig.savefig(os.path.splitext(png_path)[0] + "." + ext)
    plt.close(fig)
    return pv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--boot", type=int, default=None)
    a = ap.parse_args()
    run = a.run or sorted(glob.glob(os.path.join(ROOT, "experiments", "final_2*")))[-1]
    cfg = json.load(open(os.path.join(run, "config_final.used.json"), encoding="utf-8"))
    frozen = json.load(open(os.path.join(run, "results", "frozen_params.json"), encoding="utf-8"))
    B = a.boot or cfg["bootstrap"]["resamples"]
    tie, budget = cfg["tie_break_seed"], cfg["primary_budget"]
    out = os.path.join(ROOT, "experiments", "cross_dataset_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    df = E.load_panel(os.path.join(run, "dataset", "panel.csv.gz"))
    sp = E.split_cutoffs(df, cfg)
    feats, params, hps, seeds = frozen["features"], frozen["weights"], frozen["hyperparameters"], frozen["seeds"]
    tr = E.cohort(df, "pit", sp["train"])
    print("training frozen models", flush=True)
    models = {k: E.seed_ensemble(k, tr, feats, hps[k], cfg, seeds) for k in ("LR", "GBM")}
    port = {k: E.seed_ensemble(k, tr, PORTABLE, hps[k], cfg, cfg["model_seeds"][:3]) for k in ("LR", "GBM")}

    def scorers(portable=False):
        sc = {p: (lambda name: (lambda g: E.score_policy(g, name, params.get(name, {}), cfg)))(p) for p in POLICIES[:5]}
        for k in ("LR", "GBM"):
            ms, fs = (port[k], PORTABLE) if portable else (models[k], feats)
            sc[k] = (lambda ms_, fs_: (lambda g: E.ens_predict(ms_, g, fs_, cfg)))(ms, fs)
        return sc

    # ---------------------------------------------------------------- datasets
    data = {}
    data["D1"] = (E.groups_of(E.cohort(df, "pit", sp["test"])), scorers(),
                  "DT137-PIT test 2026-06…09, nhãn vào KEV trong 90 ngày (tập chính)")
    c180 = [c for c in sp["all"] if cfg["sensitivity_180_cutoffs"][0] <= c <= cfg["sensitivity_180_cutoffs"][-1]]
    data["D2"] = (E.groups_of(E.cohort(df, "pit", c180, label="label_180")), scorers(),
                  "DT137-PIT 2026-04…06, nhãn vào KEV trong 180 ngày")
    mid_cfg = cfg["midterm_cutoff"]
    mid = df.loc[(df["panel"] == "midterm") & (df["kev_before"] == 0)].copy()
    cand = pd.read_csv(os.path.join(ROOT, mid_cfg["candidates"]), encoding="utf-8-sig", usecols=["cve", "future_kev", "kev_before_cutoff"])
    cand = cand.loc[cand["kev_before_cutoff"] == 0]
    mid = mid.merge(cand[["cve", "future_kev"]], on="cve", how="inner")
    mid["y"] = mid["future_kev"].astype(int)
    data["D3"] = ([mid], scorers(), "Bộ giữa kỳ 17/06/2026, nhãn vào KEV sau mốc (đến 24/09/2026)")
    data["D4"] = (E.groups_of(E.cohort(df, "legacy", sp["test"])), scorers(portable=True),
                  "CVE công bố 2023–2024 (feed NVD 2023/2024) tại 4 mốc test, nhãn KEV 90 ngày; mô hình dùng 12 đặc trưng chung")
    # D5: different ground truth = first public Exploit-DB exploit within 90 days
    edb = P.load_exploitdb(os.path.join(ROOT, cfg["sources"]["exploitdb"]))
    edb_max = max(max(v) for v in edb.values())
    c5 = [c for c in sp["test"] if P.utc(c) + timedelta(days=90) <= edb_max]
    d5 = df.loc[(df["panel"] == "pit") & (df["kev_before"] == 0) & df["cutoff"].isin(c5)
                & (df["edb_before"] == 0) & (df["msf_before"] == 0) & (df["exploit_ref"] == 0)].copy()

    def edb_label(r):
        T = P.utc(r.cutoff)
        return int(any(T <= x < T + timedelta(days=90) for x in edb.get(r.cve, [])))
    d5["y"] = [edb_label(r) for r in d5[["cve", "cutoff"]].itertuples(index=False)]
    data["D5"] = (E.groups_of(d5), scorers(),
                  f"DT137-PIT {c5[0][:7]}…{c5[-1][:7]}, CVE chưa có exploit; nhãn = có exploit công khai trên Exploit-DB trong 90 ngày "
                  f"(Exploit-DB tới {edb_max:%d/%m/%Y})")

    # ---------------------------------------------------------------- evaluate
    met, mcn, dsr = [], [], []
    for name, (groups, sc, desc) in data.items():
        print(name, "rows", sum(len(g) for g in groups), "pos", sum(int(g.y.sum()) for g in groups), flush=True)
        scores = {p: [sc[p](g) for g in groups] for p in POLICIES}
        bs = M.PairedBootstrap([(g["y"].to_numpy(), g["cve"].to_numpy()) for g in groups], B, cfg["bootstrap"]["seed"])
        boot = bs.run(scores, cfg["budgets"], cfg["k_values"], tie)
        for p in POLICIES:
            ms = [M.evaluate_scores(s, g["y"].to_numpy(), g["cve"].to_numpy(), cfg["budgets"], cfg["k_values"], tie)
                  for g, s in zip(groups, scores[p])]
            row = {"dataset": name, "policy": p}
            for k in ("recall@1%", "recall@5%", "recall@10%", "ap"):
                row[k] = float(np.mean([m[k] for m in ms]))
                row[k + "_lo"], row[k + "_hi"] = M.ci(boot[p][k])
            met.append(row)
        hits = {p: np.concatenate([M.hits_at_budget(s, g["y"].to_numpy(), g["cve"].to_numpy(), budget, tie)
                                   for g, s in zip(groups, scores[p])]) for p in POLICIES}
        rows = []
        for p in POLICIES[:-1]:
            b = int(np.sum(hits["GBM"] & ~hits[p]))
            c = int(np.sum(~hits["GBM"] & hits[p]))
            rows.append({"dataset": name, "comparison": f"GBM vs {p}", "hits_gbm": int(hits["GBM"].sum()),
                         "hits_other": int(hits[p].sum()), "only_gbm": b, "only_other": c, "p_exact": M.mcnemar_exact(b, c)})
        for r, adj in zip(rows, M.holm([r["p_exact"] for r in rows])):
            r["p_holm"] = float(adj)
        mcn += rows
        allg = pd.concat(groups)
        dsr.append({"dataset": name, "description": desc, "cutoffs": len(groups), "rows": len(allg),
                    "cves": int(allg["cve"].nunique()), "positives": int(allg["y"].sum()),
                    "positive_cves": int(allg.loc[allg.y == 1, "cve"].nunique())})
    met, mcn, dsr = pd.DataFrame(met), pd.DataFrame(mcn), pd.DataFrame(dsr)
    met.to_csv(os.path.join(out, "cross_dataset_metrics.csv"), index=False)
    mcn.to_csv(os.path.join(out, "cross_dataset_mcnemar.csv"), index=False)
    dsr.to_csv(os.path.join(out, "cross_dataset_datasets.csv"), index=False)

    # check: D1 must reproduce the official run
    off = pd.read_csv(os.path.join(run, "results", "test_metrics.csv")).set_index("policy")
    d1 = met[met.dataset == "D1"].set_index("policy")
    check = {p: [round(float(d1.loc[p, "recall@5%"]), 6), round(float(off.loc[p, "recall@5%"]), 6)] for p in POLICIES}

    pv = plot_cross_dataset(met, os.path.join(out, "fig_cross_dataset.png"))

    summ = {"official_run": os.path.relpath(run, ROOT).replace("\\", "/"), "bootstrap_resamples": B,
            "frozen_from": "results/frozen_params.json (nothing tuned on D2-D5)",
            "d1_reproduces_official_recall5": check, "exploitdb_max_date": f"{edb_max:%Y-%m-%d}", "d5_cutoffs": c5,
            "seconds": round(time.time() - t0, 1)}
    json.dump(summ, open(os.path.join(out, "summary.json"), "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    print(dsr.to_string())
    print(pv.round(3).to_string())
    print(json.dumps(check))
    print("->", out)


if __name__ == "__main__":
    main()
