"""Khảo sát các tham số chọn tay của PITRank-GBM, chỉ trên VALIDATION (test không dùng).

Mỗi cấu hình: huấn luyện trên train với 3 seed (0, 1, 2) như lúc tinh chỉnh trong
evaluate_final.tune_learned, tính Recall@5% macro và AP macro trên 3 mốc validation, lấy trung bình 3 seed.
Các tham số không khảo sát giữ đúng giá trị đã khóa trong frozen_params.json.

  1. Tỉ lệ giữ mẫu âm khi huấn luyện: 5%, 10%, 20%, 50%, 100%
  2. Tốc độ học x độ sâu cây: {0,03; 0,05; 0,1} x {2; 3; 4; 6}
  3. Số cây (vòng boosting): 100, 200, 300, 400
Sau đó, với cấu hình tốt nhất của mỗi khảo sát: dựng ensemble 10 seed (đúng như mô hình thật),
đếm số lượt dương validation bắt được ở 5% và so với cấu hình đang dùng bằng McNemar chính xác.

    python -X utf8 tools/khao_sat_tham_so.py
"""
import argparse, glob, json, os, sys, time

import numpy as np
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))
import evaluate_final as E  # noqa: E402
import metrics_final as M  # noqa: E402

SEEDS = (0, 1, 2)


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
    t0 = time.time()
    cfg = json.load(open(os.path.join(run, "config_final.used.json"), encoding="utf-8"))
    fz = json.load(open(os.path.join(run, "results", "frozen_params.json"), encoding="utf-8"))
    panel = os.path.join(run, "dataset", "panel.csv.gz")
    df = E.load_panel(panel)
    sp = E.split_cutoffs(df, cfg)
    tr = E.cohort(df, "pit", sp["train"])
    va = E.groups_of(E.cohort(df, "pit", sp["validation"]))
    feats = fz["features"]
    base_hp = dict(fz["hyperparameters"]["GBM"])
    base_rate = cfg["negative_sampling_rate"]
    key = f"recall@{cfg['primary_budget']:.0%}"

    def evaluate(hp, rate):
        ms = []
        for s in SEEDS:
            m = E.fit("GBM", tr, feats, hp, s, rate)
            r, _ = E.macro(va, lambda g: E.predict(m, g, feats, rate), cfg, cfg["tie_break_seed"])
            ms.append(r)
        return float(np.mean([m[key] for m in ms])), float(np.mean([m["ap"] for m in ms]))

    rows = []
    for rate in (0.05, 0.1, 0.2, 0.5, 1.0):
        r, apv = evaluate(base_hp, rate)
        rows.append({"khao_sat": "ti_le_giu_mau_am", "gia_tri": rate, **base_hp, "rate": rate, "val_recall5": r, "val_ap": apv})
    for lr in (0.03, 0.05, 0.1):
        for depth in (2, 3, 4, 6):
            hp = dict(base_hp, learning_rate=lr, max_depth=depth)
            r, apv = evaluate(hp, base_rate)
            rows.append({"khao_sat": "toc_do_hoc_x_do_sau", "gia_tri": f"{lr}/{depth}", **hp, "rate": base_rate,
                         "val_recall5": r, "val_ap": apv})
    for it in (100, 200, 300, 400):
        hp = dict(base_hp, max_iter=it)
        r, apv = evaluate(hp, base_rate)
        rows.append({"khao_sat": "so_cay", "gia_tri": it, **hp, "rate": base_rate, "val_recall5": r, "val_ap": apv})
    res = pd.DataFrame(rows)
    out = a.out or os.path.join(run, "results")
    os.makedirs(out, exist_ok=True)
    res.to_csv(os.path.join(out, "khao_sat_tham_so.csv"), index=False)
    def hits(hp, rate):
        ms = [E.fit("GBM", tr, feats, hp, s, rate) for s in cfg["model_seeds"]]
        out = []
        for g in va:
            sc = np.mean([E.predict(m, g, feats, rate) for m in ms], axis=0)
            y = g["y"].to_numpy()
            # hits_at_budget giữ đúng thứ tự CVE; positive_ranks trả hạng đã sắp xếp nên không ghép cặp được
            out += list(M.hits_at_budget(sc, y, g["cve"].to_numpy(), cfg["primary_budget"], cfg["tie_break_seed"]))
        return np.array(out)

    cur = hits(base_hp, base_rate)
    checks = []
    for name, g in res.groupby("khao_sat", sort=False):
        b = g.sort_values(["val_recall5", "val_ap"], ascending=False).iloc[0]
        hp = {"learning_rate": float(b.learning_rate), "max_depth": int(b.max_depth), "max_iter": int(b.max_iter)}
        new = hits(hp, float(b.rate))
        bb, cc = int((new & ~cur).sum()), int((cur & ~new).sum())
        checks.append({"khao_sat": name, "cau_hinh_tot_nhat": b.gia_tri, "hits_tot_nhat": int(new.sum()),
                       "hits_dang_dung": int(cur.sum()), "tong_duong": len(cur), "chi_moi_bat": bb,
                       "chi_cu_bat": cc, "p_mcnemar": M.mcnemar_exact(bb, cc)})
    pd.DataFrame(checks).to_csv(os.path.join(out, "khao_sat_tham_so_mcnemar.csv"), index=False)
    print(f"Run: {os.path.relpath(run, ROOT)}  ({time.time() - t0:.0f} s)  — chỉ dùng VALIDATION, 3 seed")
    print(f"Đang dùng: tỉ lệ âm {base_rate}, tốc độ học {base_hp['learning_rate']}, độ sâu {base_hp['max_depth']}, "
          f"số cây {base_hp['max_iter']}")
    for name, g in res.groupby("khao_sat", sort=False):
        print(f"\n[{name}]")
        best = g.sort_values(["val_recall5", "val_ap"], ascending=False).iloc[0]["gia_tri"]
        for _, r in g.iterrows():
            mark = "  <- tốt nhất" if r.gia_tri == best else ""
            print(f"  {str(r.gia_tri):>9}: Recall@5% {r.val_recall5:.3f}  AP {r.val_ap:.4f}{mark}")
    print("\nKiểm tra bằng ensemble 10 seed (validation, ngân sách 5%):")
    for c in checks:
        print(f"  {c['khao_sat']}: tốt nhất {c['cau_hinh_tot_nhat']} bắt {c['hits_tot_nhat']}/{c['tong_duong']}, "
              f"đang dùng bắt {c['hits_dang_dung']}/{c['tong_duong']}; chỉ mới bắt {c['chi_moi_bat']}, "
              f"chỉ cũ bắt {c['chi_cu_bat']}, McNemar p = {c['p_mcnemar']:.3f}")


if __name__ == "__main__":
    main()
