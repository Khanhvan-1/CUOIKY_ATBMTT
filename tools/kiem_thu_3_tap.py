"""Kiểm thử PITRank-Hybrid (đã khóa trên validation) trên 3 tệp dữ liệu thật + loại bỏ thành phần.

  Tập 1 (D1): DT137-PIT test 06–09/2026, nhãn vào CISA KEV trong 90 ngày  (tập chính)
  Tập 2 (D2): DT137-PIT 04–06/2026, nhãn vào KEV trong 180 ngày          (giai đoạn + nhãn khác)
  Tập 3 (D3): bộ dữ liệu giữa kỳ, mốc 17/06/2026, nhãn vào KEV đến 24/09/2026
Không chỉnh gì trên 3 tập này. Chỉ số: Recall@5%, AP, ROC-AUC (trung bình các mốc), số lượt bắt được ở 5%,
McNemar chính xác so với công thức bài báo (CVSS/10 × EPSS).
Loại bỏ thành phần (trên tập 1): bỏ từng nhóm đặc trưng, huấn luyện lại 10 seed với cùng tham số.

    python -X utf8 tools/kiem_thu_3_tap.py
"""
import argparse, glob, json, os, sys, time

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))
import evaluate_final as E  # noqa: E402
import metrics_final as M   # noqa: E402

POL = ["HYBRID", "GBM", "CVSSxEPSS", "CVSS", "EPSS"]
NAME = {"HYBRID": "PITRank-Hybrid", "GBM": "PITRank-GBM", "CVSSxEPSS": "CVSS×EPSS (bài báo)", "CVSS": "CVSS", "EPSS": "EPSS"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default=None)
    ap.add_argument("--hybrid", default=None, help="thư mục có hybrid_frozen.json (mặc định <run>/results_hybrid)")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    run = a.run or sorted(d for d in glob.glob(os.path.join(ROOT, "experiments", "final_2*"))
                          if os.path.exists(os.path.join(d, "dataset", "panel.csv.gz")))[-1]
    run = run if os.path.isabs(run) else os.path.join(ROOT, run)
    hyb_dir = a.hybrid or os.path.join(run, "results_hybrid")
    out = a.out or hyb_dir
    os.makedirs(out, exist_ok=True)
    t0 = time.time()
    cfg = json.load(open(os.path.join(run, "config_final.used.json"), encoding="utf-8"))
    fz = json.load(open(os.path.join(run, "results", "frozen_params.json"), encoding="utf-8"))
    hz = json.load(open(os.path.join(hyb_dir, "hybrid_frozen.json"), encoding="utf-8"))
    tie, budget = cfg["tie_break_seed"], cfg["primary_budget"]
    df = E.load_panel(os.path.join(run, "dataset", "panel.csv.gz"))
    df["paper_score"] = df["cvss"].fillna(0.0) / 10.0 * df["epss"]
    sp = E.split_cutoffs(df, cfg)
    tr = E.cohort(df, "pit", sp["train"])
    f17, f18 = fz["features"], hz["features"]
    gbm = E.seed_ensemble("GBM", tr, f17, fz["hyperparameters"]["GBM"], cfg, fz["seeds"])
    hyb = E.seed_ensemble("GBM", tr, f18, hz["hyperparameters"], cfg, fz["seeds"])

    def score(p, g, models=None, feats=None):
        if p == "HYBRID":
            return E.ens_predict(models or hyb, g, feats or f18, cfg)
        if p == "GBM":
            return E.ens_predict(gbm, g, f17, cfg)
        return E.score_policy(g, p, {}, cfg)

    c180 = [c for c in sp["all"] if cfg["sensitivity_180_cutoffs"][0] <= c <= cfg["sensitivity_180_cutoffs"][-1]]
    mid_cfg = cfg["midterm_cutoff"]
    mid = df.loc[(df["panel"] == "midterm") & (df["kev_before"] == 0)].copy()
    cand = pd.read_csv(os.path.join(ROOT, mid_cfg["candidates"]), encoding="utf-8-sig",
                       usecols=["cve", "future_kev", "kev_before_cutoff"])
    mid = mid.merge(cand.loc[cand["kev_before_cutoff"] == 0, ["cve", "future_kev"]], on="cve", how="inner")
    mid["y"] = mid["future_kev"].astype(int)
    sets = {"Tập 1": (E.groups_of(E.cohort(df, "pit", sp["test"])), "DT137-PIT test 06–09/2026, KEV trong 90 ngày"),
            "Tập 2": (E.groups_of(E.cohort(df, "pit", c180, label="label_180")), "DT137-PIT 04–06/2026, KEV trong 180 ngày"),
            "Tập 3": ([mid], "Bộ giữa kỳ 17/06/2026, KEV đến 24/09/2026")}

    def evaluate(groups, scs):
        R, A, U, hits = [], [], [], []
        for g, s in zip(groups, scs):
            y = g["y"].to_numpy()
            m = M.evaluate_scores(s, y, g["cve"].to_numpy(), [budget], [], tie)
            R.append(m[f"recall@{budget:.0%}"]); A.append(m["ap"]); U.append(roc_auc_score(y, s))
            # hits_at_budget giữ đúng thứ tự CVE; positive_ranks trả hạng đã sắp xếp nên không ghép cặp được
            hits += list(M.hits_at_budget(s, y, g["cve"].to_numpy(), budget, tie))
        return float(np.mean(R)), float(np.mean(A)), float(np.mean(U)), np.array(hits)

    info, rows, mc = [], [], []
    for name, (groups, desc) in sets.items():
        info.append({"tap": name, "mo_ta": desc, "so_moc": len(groups), "so_dong": int(sum(len(g) for g in groups)),
                     "luot_duong": int(sum(g["y"].sum() for g in groups)),
                     "cve_duong": int(pd.concat(groups).loc[lambda d: d.y == 1, "cve"].nunique())})
        H = {}
        for p in POL:
            r, apv, auc, h = evaluate(groups, [score(p, g) for g in groups])
            H[p] = h
            rows.append({"tap": name, "policy": p, "recall5": r, "ap": apv, "roc_auc": auc, "hits": int(h.sum()), "pos": len(h)})
        for rival in ("CVSSxEPSS", "GBM"):
            b, c = int((H["HYBRID"] & ~H[rival]).sum()), int((H[rival] & ~H["HYBRID"]).sum())
            mc.append({"tap": name, "so_voi": rival, "chi_hybrid_bat": b, "chi_doi_thu_bat": c, "p": M.mcnemar_exact(b, c)})
    padj = M.holm([x["p"] for x in mc])
    for x, p in zip(mc, padj):
        x["p_holm"] = p
    abl = []
    groups1 = sets["Tập 1"][0]
    va = E.groups_of(E.cohort(df, "pit", sp["validation"]))
    fgroups = dict(cfg["feature_groups"], paper=["paper_score"])
    labels = {"(đủ 5 thành phần)": None, "bỏ nhóm CVSS": "cvss", "bỏ nhóm EPSS": "epss", "bỏ nhóm khai thác": "exploit",
              "bỏ nhóm thông tin chung": "meta", "bỏ điểm bài báo CVSS×EPSS": "paper"}
    for lab, grp in labels.items():
        feats = [f for f in f18 if grp is None or f not in fgroups[grp]]
        ms = hyb if grp is None else E.seed_ensemble("GBM", tr, feats, hz["hyperparameters"], cfg, fz["seeds"])
        rv, apv_v, _, _ = evaluate(va, [score("HYBRID", g, ms, feats) for g in va])
        rt, apt, auct, h = evaluate(groups1, [score("HYBRID", g, ms, feats) for g in groups1])
        abl.append({"cau_hinh": lab, "so_dac_trung": len(feats), "val_recall5": rv, "test_recall5": rt,
                    "test_ap": apt, "test_auc": auct, "test_hits": int(h.sum())})
    pd.DataFrame(info).to_csv(os.path.join(out, "kiem_thu_3_tap_thong_tin.csv"), index=False)
    pd.DataFrame(rows).to_csv(os.path.join(out, "kiem_thu_3_tap_ket_qua.csv"), index=False)
    pd.DataFrame(mc).to_csv(os.path.join(out, "kiem_thu_3_tap_mcnemar.csv"), index=False)
    pd.DataFrame(abl).to_csv(os.path.join(out, "loai_bo_thanh_phan.csv"), index=False)
    print(f"({time.time() - t0:.0f} s)")
    for i in info:
        print(f"\n{i['tap']}: {i['mo_ta']} | {i['so_moc']} mốc, {i['so_dong']:,} dòng, {i['luot_duong']} lượt dương ({i['cve_duong']} CVE)")
        for r in rows:
            if r["tap"] == i["tap"]:
                print(f"   {NAME[r['policy']]:<22} Recall@5% {r['recall5']:.3f}  AP {r['ap']:.4f}  ROC-AUC {r['roc_auc']:.3f}  bắt {r['hits']}/{r['pos']}")
        for x in mc:
            if x["tap"] == i["tap"]:
                print(f"   Hybrid vs {NAME[x['so_voi']]}: chỉ Hybrid bắt {x['chi_hybrid_bat']}, chỉ đối thủ bắt {x['chi_doi_thu_bat']}, "
                      f"p = {x['p']:.4f}, p Holm (6 phép) = {x['p_holm']:.4f}")
    print("\nLoại bỏ thành phần (huấn luyện lại 10 seed, cùng tham số):")
    for x in abl:
        print(f"   {x['cau_hinh']:<28} {x['so_dac_trung']:>2} đặc trưng  val {x['val_recall5']:.3f}  test {x['test_recall5']:.3f} "
              f"(bắt {x['test_hits']}/92)  AP {x['test_ap']:.4f}  AUC {x['test_auc']:.3f}")


if __name__ == "__main__":
    main()
