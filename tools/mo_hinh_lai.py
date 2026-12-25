"""Mô hình lai PITRank-Hybrid: GBM + điểm của bài báo gốc (CVSS/10 × EPSS, Harry et al. 2025) làm đặc trưng thứ 18.

Giao thức (giống evaluate_final, chốt trước khi chạy test):
  1. Chọn tốc độ học x độ sâu trên lưới {0,03; 0,05; 0,1} x {2; 3; 4; 6} (200 cây, giữ 20% mẫu âm),
     mỗi cấu hình 3 seed, tiêu chí (Recall@5% macro, AP) trên VALIDATION.
  2. Khóa cấu hình, huấn luyện ensemble 10 seed trên train.
  3. Chạy test MỘT lần: Recall@1..10%, AP, bootstrap 2.000 lần (KTC 95%), McNemar chính xác ở 5%
     so với từng đối thủ, hiệu chỉnh Holm.

    python -X utf8 tools/mo_hinh_lai.py
"""
import argparse, glob, itertools, json, os, sys, time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))
import evaluate_final as E  # noqa: E402
import metrics_final as M   # noqa: E402

GRID = {"learning_rate": [0.03, 0.05, 0.1], "max_depth": [2, 3, 4, 6]}
BUDGETS = [i / 100 for i in range(1, 11)]
RIVALS = ["CVSSxEPSS", "EPSS", "CVSS", "LR", "GBM"]
NAMES = {"HYBRID": "PITRank-Hybrid", "GBM": "PITRank-GBM", "LR": "Hồi quy logistic", "CVSS": "CVSS",
         "EPSS": "EPSS", "CVSSxEPSS": "CVSS×EPSS (bài báo)"}


def latest_run():
    runs = sorted(d for d in glob.glob(os.path.join(ROOT, "experiments", "final_*"))
                  if os.path.exists(os.path.join(d, "results", "frozen_params.json")))
    return runs[-1]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    run = os.path.join(ROOT, a.run) if a.run and not os.path.isabs(a.run) else (a.run or latest_run())
    out = a.out or os.path.join(run, "results_hybrid")
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    cfg = json.load(open(os.path.join(run, "config_final.used.json"), encoding="utf-8"))
    fz = json.load(open(os.path.join(run, "results", "frozen_params.json"), encoding="utf-8"))
    df = E.load_panel(os.path.join(run, "dataset", "panel.csv.gz"))
    df["paper_score"] = df["cvss"].fillna(0.0) / 10.0 * df["epss"]
    sp = E.split_cutoffs(df, cfg)
    tr = E.cohort(df, "pit", sp["train"])
    va = E.groups_of(E.cohort(df, "pit", sp["validation"]))
    te = E.groups_of(E.cohort(df, "pit", sp["test"]))
    tie, rate = cfg["tie_break_seed"], cfg["negative_sampling_rate"]
    f17 = fz["features"]
    f18 = f17 + ["paper_score"]
    base = dict(fz["hyperparameters"]["GBM"])

    # 1. selection on validation only
    rec, best = [], None
    for lr, depth in itertools.product(GRID["learning_rate"], GRID["max_depth"]):
        hp = dict(base, learning_rate=lr, max_depth=depth)
        ms = []
        for s in (0, 1, 2):
            m = E.fit("GBM", tr, f18, hp, s, rate)
            r, _ = E.macro(va, lambda g: E.predict(m, g, f18, rate), cfg, tie)
            ms.append(r)
        avg = {k: float(np.mean([m[k] for m in ms])) for k in ("recall@5%", "ap")}
        rec.append({**hp, "val_recall5": avg["recall@5%"], "val_ap": avg["ap"]})
        obj = (avg["recall@5%"], avg["ap"])
        if best is None or obj > best[0]:
            best = (obj, hp)
    hp = best[1]
    pd.DataFrame(rec).to_csv(os.path.join(out, "hybrid_chon_tham_so_validation.csv"), index=False)
    json.dump({"features": f18, "hyperparameters": hp, "selected_on": "validation",
               "grid": GRID, "seeds": cfg["model_seeds"]}, open(os.path.join(out, "hybrid_frozen.json"), "w"), indent=2)
    print(f"Chọn trên validation: tốc độ học {hp['learning_rate']}, độ sâu {hp['max_depth']} "
          f"(Recall@5% val {best[0][0]:.3f}, AP {best[0][1]:.4f})")

    # 2. freeze + train ensembles
    hyb = E.seed_ensemble("GBM", tr, f18, hp, cfg, cfg["model_seeds"])
    gbm = E.seed_ensemble("GBM", tr, f17, base, cfg, cfg["model_seeds"])
    lr_m = E.seed_ensemble("LR", tr, f17, fz["hyperparameters"]["LR"], cfg, cfg["model_seeds"])

    def scorer(name, g):
        if name == "HYBRID":
            return E.ens_predict(hyb, g, f18, cfg)
        if name == "GBM":
            return E.ens_predict(gbm, g, f17, cfg)
        if name == "LR":
            return E.ens_predict(lr_m, g, f17, cfg)
        return E.score_policy(g, name, {}, cfg)

    names = ["HYBRID"] + RIVALS
    val_scores = {n: [scorer(n, g) for g in va] for n in names}
    test_scores = {n: [scorer(n, g) for g in te] for n in names}

    # 3. test once
    rows = []
    for n in names:
        for split, groups, scs in (("validation", va, val_scores[n]), ("test", te, test_scores[n])):
            m, _ = E.macro(groups, lambda g, _it=iter(scs): next(_it), dict(cfg, budgets=BUDGETS), tie)
            rows.append({"policy": n, "split": split, **{k: v for k, v in m.items()
                                                       if k.startswith("recall@") and "%" in k or k == "ap"}})
    pd.DataFrame(rows).to_csv(os.path.join(out, "hybrid_recall_1_10.csv"), index=False)
    B = cfg["bootstrap"]["resamples"]
    bs = M.PairedBootstrap([(g["y"].to_numpy(), g["cve"].to_numpy()) for g in te], B, cfg["bootstrap"]["seed"])
    boot = bs.run(test_scores, [0.05], cfg["k_values"], tie)
    ci = {n: M.ci(boot[n]["recall@5%"]) for n in names}
    ci_ap = {n: M.ci(boot[n]["ap"]) for n in names}
    y_all = [g["y"].to_numpy() for g in te]

    def hits(n):
        out_ = []
        for g, s in zip(te, test_scores[n]):
            y = g["y"].to_numpy()
            # hits_at_budget giữ đúng thứ tự CVE; positive_ranks trả hạng đã sắp xếp nên không ghép cặp được
            out_ += list(M.hits_at_budget(s, y, g["cve"].to_numpy(), 0.05, tie))
        return np.array(out_)

    h = {n: hits(n) for n in names}
    mc = []
    for r in RIVALS:
        b, c = int((h["HYBRID"] & ~h[r]).sum()), int((h[r] & ~h["HYBRID"]).sum())
        d = boot["HYBRID"]["recall@5%"] - boot[r]["recall@5%"]
        mc.append({"so_voi": r, "hybrid_hits": int(h["HYBRID"].sum()), "rival_hits": int(h[r].sum()),
                   "chi_hybrid_bat": b, "chi_doi_thu_bat": c, "p": M.mcnemar_exact(b, c),
                   "chenh_recall5": float(d.mean()), "chenh_lo": M.ci(d)[0], "chenh_hi": M.ci(d)[1]})
    padj = M.holm([x["p"] for x in mc])
    for x, p in zip(mc, padj):
        x["p_holm"] = p
    pd.DataFrame(mc).to_csv(os.path.join(out, "hybrid_mcnemar_test.csv"), index=False)
    tm = {r["policy"]: r for r in rows if r["split"] == "test"}
    print(f"\nTEST (chạy một lần, {time.time() - t0:.0f} s)")
    for n in names:
        print(f"  {NAMES[n]:<22} Recall@5% {tm[n]['recall@5%']:.3f} [{ci[n][0]:.3f}; {ci[n][1]:.3f}]  "
              f"AP {tm[n]['ap']:.4f} [{ci_ap[n][0]:.4f}; {ci_ap[n][1]:.4f}]  bắt {int(h[n].sum())}/{len(h[n])}")
    print("\nMcNemar ở 5% (Holm trên 5 phép so):")
    for x in mc:
        print(f"  Hybrid vs {NAMES[x["so_voi"]]:<20} chỉ Hybrid bắt {x["chi_hybrid_bat"]:>2}, chỉ đối thủ bắt {x["chi_doi_thu_bat"]:<2} "
              f"p = {x['p']:.4f}  p Holm = {x['p_holm']:.4f}  chênh {x['chenh_recall5']:+.3f} "
              f"[{x['chenh_lo']:+.3f}; {x['chenh_hi']:+.3f}]")
    print("\nRecall test theo ngân sách 1..10%:")
    for b in BUDGETS:
        k = f"recall@{b:.0%}"
        vals = {n: tm[n][k] for n in names}
        top = max(vals, key=vals.get)
        print(f"  {b:4.0%}: " + "  ".join(f"{NAMES[n].split(' ')[0]} {vals[n]:.3f}" for n in names) + f"   cao nhất: {NAMES[top]}")


if __name__ == "__main__":
    main()
