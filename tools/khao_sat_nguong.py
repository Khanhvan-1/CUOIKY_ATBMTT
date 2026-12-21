"""Khảo sát ngưỡng ngân sách vá 1%..10% (chọn trên VALIDATION, test chỉ để báo cáo).

Dùng lại đúng mô hình đã khóa của một lần chạy (frozen_params.json): huấn luyện lại
ensemble 10 seed trên train với tham số đã chọn, rồi với mỗi ngân sách b = 1%..10%:
  * Recall@b macro trên 3 mốc validation và 4 mốc test,
  * ngưỡng xác suất tau(b) = trung bình qua các mốc validation của điểm tại vị trí K = ceil(b*N),
  * trên test: số dòng bị gắn cờ khi dùng tau(b), số lượt dương bắt được.
Ngân sách chính của đồ án vẫn là primary_budget = 5% (chốt trước khi xem test). Khảo sát này
kiểm tra mức 5% có nằm ở vùng hợp lý không, bằng điểm khuỷu Kneedle (Satopää et al. 2011,
DOI 10.1109/ICDCSW.2011.20) tính trên validation: chuẩn hóa b và Recall về [0,1],
điểm khuỷu = b có (Recall_chuẩn − b_chuẩn) lớn nhất.

    python -X utf8 tools/khao_sat_nguong.py
    python -X utf8 tools/khao_sat_nguong.py --run experiments/final_20261215T025832Z
"""
import argparse, glob, json, math, os, sys, time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))
import evaluate_final as E  # noqa: E402
import metrics_final as M   # noqa: E402

BUDGETS = [i / 100 for i in range(1, 11)]
POLICIES = ["GBM", "LR", "CVSS", "EPSS", "CVSSxEPSS"]


def latest_run():
    runs = sorted(d for d in glob.glob(os.path.join(ROOT, "experiments", "final_*"))
                  if os.path.exists(os.path.join(d, "results", "frozen_params.json")))
    return runs[-1]


def panel_of(run):
    for c in (os.path.join(run, "dataset", "panel.csv.gz"),
              os.path.join(ROOT, "experiments", "final_run", "dataset", "panel.csv.gz")):
        if os.path.exists(c):
            return c
    sys.exit("Không tìm thấy dataset/panel.csv.gz")


def recall_at(groups, scores, b, tie):
    vals, hits, pos = [], 0, 0
    for g, s in zip(groups, scores):
        y = g["y"].to_numpy()
        ranks = M.positive_ranks(s, y, M.tie_keys(g["cve"].to_numpy(), tie))
        k = M.budget_k(len(y), b)
        h = int((ranks < k).sum())
        vals.append(h / max(int(y.sum()), 1)); hits += h; pos += int(y.sum())
    return float(np.mean(vals)), hits, pos


def kneedle(xs, ys):
    x = (np.array(xs) - xs[0]) / (xs[-1] - xs[0])
    y = (np.array(ys) - min(ys)) / (max(ys) - min(ys))
    d = y - x
    return int(np.argmax(d)), d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    run = os.path.join(ROOT, a.run) if a.run and not os.path.isabs(a.run) else (a.run or latest_run())
    t0 = time.time()
    cfg = json.load(open(os.path.join(run, "config_final.used.json"), encoding="utf-8"))
    fz = json.load(open(os.path.join(run, "results", "frozen_params.json"), encoding="utf-8"))
    tie = cfg["tie_break_seed"]
    df = E.load_panel(panel_of(run))
    sp = E.split_cutoffs(df, cfg)
    tr = E.cohort(df, "pit", sp["train"])
    va = E.groups_of(E.cohort(df, "pit", sp["validation"]))
    te = E.groups_of(E.cohort(df, "pit", sp["test"]))
    feats = fz["features"]
    models = {k: E.seed_ensemble(k, tr, feats, fz["hyperparameters"][k], cfg, fz["seeds"]) for k in ("GBM", "LR")}

    def scores(name, groups):
        if name in models:
            return [E.ens_predict(models[name], g, feats, cfg) for g in groups]
        return [E.score_policy(g, name, fz["weights"].get(name, {}), cfg) for g in groups]

    S = {p: (scores(p, va), scores(p, te)) for p in POLICIES}
    rows = []
    for b in BUDGETS:
        for p in POLICIES:
            sv, st = S[p]
            rv, hv, pv = recall_at(va, sv, b, tie)
            rt, ht, pt = recall_at(te, st, b, tie)
            row = {"budget": b, "policy": p, "val_recall": rv, "val_hits": hv, "val_pos": pv,
                   "test_recall": rt, "test_hits": ht, "test_pos": pt}
            if p == "GBM":
                tau = E.tau_star(va, lambda g, _s=iter(sv): next(_s), b)
                s_all = np.concatenate(st); y_all = np.concatenate([g["y"].to_numpy() for g in te])
                flag = s_all >= tau
                row.update({"tau": tau, "test_flagged": int(flag.sum()), "test_flagged_frac": float(flag.mean()),
                            "test_tp_at_tau": int((flag & (y_all == 1)).sum())})
            rows.append(row)
    res = pd.DataFrame(rows)
    g = res[res.policy == "GBM"].reset_index(drop=True)
    i, d = kneedle(list(g.budget), list(g.val_recall))
    g["kneedle_val"] = d
    knee = float(g.budget[i])
    primary = float(cfg["primary_budget"])
    j = int(np.argmin(np.abs(g.budget - primary)))
    out = a.out or os.path.join(run, "results")
    os.makedirs(out, exist_ok=True)
    res.to_csv(os.path.join(out, "khao_sat_nguong_1_10.csv"), index=False)
    g.to_csv(os.path.join(out, "khao_sat_nguong_gbm.csv"), index=False)
    json.dump({"primary_budget": primary, "tau_primary": float(g.tau[j]),
               "kneedle_budget": knee, "kneedle_primary": float(d[j]), "kneedle_max": float(d[i]),
               "rule": "Kneedle trên Recall@b validation của PITRank-GBM", "run": os.path.relpath(run, ROOT)},
              open(os.path.join(out, "khao_sat_nguong_chon.json"), "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        plt.rcParams.update({"svg.fonttype": "path", "pdf.fonttype": 42, "font.family": "DejaVu Sans"})
        fig, ax = plt.subplots(1, 2, figsize=(11, 3.8))
        names = {"GBM": "PITRank-GBM", "LR": "Hồi quy logistic", "CVSS": "CVSS", "EPSS": "EPSS", "CVSSxEPSS": "CVSS×EPSS"}
        for p in POLICIES:
            r = res[res.policy == p]
            for k, col in enumerate(("val_recall", "test_recall")):
                ax[k].plot(r.budget * 100, r[col], marker="o", lw=2.2 if p == "GBM" else 1.2, label=names[p])
        for k, t in enumerate(("Validation (dùng để chọn)", "Test (chỉ báo cáo)")):
            ax[k].axvline(primary * 100, color="black", ls="--", lw=1, label="Ngân sách chính 5%" if k else None)
            if knee != primary:
                ax[k].axvline(knee * 100, color="grey", ls=":", lw=1, label=f"Điểm khuỷu Kneedle {knee:.0%}" if k else None)
            ax[k].set_title(t); ax[k].set_xlabel("Ngân sách vá (% danh sách)"); ax[k].set_xticks(range(1, 11))
            ax[k].set_ylabel("Recall"); ax[k].grid(alpha=.3)
        ax[1].legend(fontsize=8, loc="lower right")
        fig.tight_layout()
        for ext in ("png", "svg", "pdf"):
            fig.savefig(os.path.join(out, f"fig_khao_sat_nguong.{ext}"), dpi=150)
    except Exception as e:  # figure is optional
        print("Không vẽ được hình:", e)
    print(f"Run: {os.path.relpath(run, ROOT)}   ({time.time() - t0:.0f} s)")
    print(" b   | Val Recall GBM | Test Recall GBM | tau(b)    | Test: gắn cờ / bắt được | Kneedle")
    for _, r in g.iterrows():
        print(f"{r.budget:4.0%} | {r.val_recall:6.3f} ({int(r.val_hits):>2}/{int(r.val_pos)}) | {r.test_recall:6.3f} ({int(r.test_hits):>2}/{int(r.test_pos)}) "
              f"| {r.tau:.6f} | {int(r.test_flagged):>6} ({r.test_flagged_frac:5.1%}) / {int(r.test_tp_at_tau):>2} | {r.kneedle_val:+.3f}")
    print(f"=> Điểm khuỷu Kneedle (validation): {knee:.0%} ({d[i]:+.3f}); ngân sách chính {primary:.0%} ({d[j]:+.3f}), "
          f"tau = {g.tau[j]:.6f}")


if __name__ == "__main__":
    main()
