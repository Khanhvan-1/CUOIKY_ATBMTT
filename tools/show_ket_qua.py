"""Show the results on the 7-minute slides in a few seconds, straight from the saved result files.

    python -X utf8 tools/show_ket_qua.py
    python -X utf8 tools/show_ket_qua.py --run experiments/final_20261215T025832Z --cross experiments/cross_dataset_20261215T031003Z

Nothing is trained or re-computed: every line reads one CSV/JSON of the run and prints the file it came from,
so the lecturer can open that file. To recompute everything from raw data: python -X utf8 src/final/run_final.py (~11 min).
Python standard library only.
"""
import argparse
import csv
import json
import pathlib
import statistics

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHORT = {"D1": "tập chính, nhãn KEV 90 ngày", "D2": "nhãn KEV 180 ngày", "D3": "dữ liệu giữa kỳ",
         "D4": "CVE cũ 2023–2024", "D5": "nhãn Exploit-DB"}


def rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def num(x, d=3):
    return f"{float(x):.{d}f}".replace(".", ",")


def dot(n):
    return f"{int(n):,}".replace(",", ".")


def line(label, value, src):
    print(f"  {label:<46} {value:<30} <- {src}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="experiments/final_20261215T025832Z")
    ap.add_argument("--cross", default="experiments/cross_dataset_20261215T031003Z")
    a = ap.parse_args()
    run, cross = ROOT / a.run, ROOT / a.cross
    res = run / "results"
    rel = lambda p: p.relative_to(p.parents[1] if p.parent.name in ("results", "dataset") else p.parent).as_posix()  # noqa: E731

    print(f"\nKẾT QUẢ DT137 / PITRank\n  run chính: {a.run}\n  5 tập:     {a.cross}\n")

    # ---------------- slide 3: midterm -> final on the midterm data (D3)
    print("[Slide 3] Giữa kỳ → Cuối kỳ, chạy trên đúng dữ liệu giữa kỳ (D3)")
    ds = {r["dataset"]: r for r in rows(cross / "cross_dataset_datasets.csv")}
    mc = [r for r in rows(cross / "cross_dataset_mcnemar.csv") if r["dataset"] == "D3"]
    d3 = ds["D3"]
    line("D3: ứng viên / CVE dương", f"{dot(d3['rows'])} / {d3['positives']}", rel(cross / "cross_dataset_datasets.csv"))
    for r in mc:
        if r["comparison"] == "GBM vs CVSS":
            other = r["comparison"].split(" vs ")[1]
            line(f"Vá 5%: {other} → GBM bắt được", f"{r['hits_other']} → {r['hits_gbm']} / {d3['positives']}  (p Holm {num(r['p_holm'])})",
                 rel(cross / "cross_dataset_mcnemar.csv"))
    audit = json.load(open(run / "dataset" / "data_audit.json", encoding="utf-8"))
    v = audit["replay_vs_snapshot_validation"]
    line("CVSS dựng lại khớp NVD", f"{dot(v['same_score'])}/{dot(v['compared'])} = {num(100 * v['same_score'] / v['compared'], 2)}%",
         rel(run / "dataset" / "data_audit.json"))

    # ---------------- slide 4: data
    print("\n[Slide 4] Chia tập theo thời gian")
    for r in rows(res / "split_summary.csv"):
        line(f"{r['split']}: {r['first']} → {r['last']}", f"{dot(r['rows'])} dòng, {r['positives']} lượt dương ({r['unique_positive_cves']} CVE)",
             rel(res / "split_summary.csv"))

    # ---------------- slide 6: main result
    print("\n[Slide 6] Kết quả chính trên tập test D1 (Recall@5%, KTC 95% bootstrap; \"rò rỉ\" = chỉ để đối chiếu)")
    tm = sorted(rows(res / "test_metrics.csv"), key=lambda r: -float(r["recall@5%"]))
    for r in tm:
        tag = " (rò rỉ)" if r["kind"] == "reference_leaky" else ""
        line(r["policy"] + tag, f"{num(r['recall@5%'])} [{num(r['recall@5%_lo'])}; {num(r['recall@5%_hi'])}]", rel(res / "test_metrics.csv"))

    # ---------------- slide 7: McNemar + seeds + SHAP
    print("\n[Slide 7] Cùng ngân sách 5%: số lượt dương bắt được và McNemar + Holm")
    mh = rows(res / "mcnemar_holm.csv")
    first = mh[0]
    line("GBM bắt được", f"{first['hits_proposed']}/{first['positives']}", rel(res / "mcnemar_holm.csv"))
    for r in mh:
        if r["comparison"] in ("GBM vs EPSS", "GBM vs CVSSxEPSS", "GBM vs CVSS", "GBM vs LR"):
            line(r["comparison"], f"{r['hits_proposed']} vs {r['hits_other']}, riêng {r['only_proposed']}/{r['only_other']}, p Holm {num(r['p_holm'])}",
                 rel(res / "mcnemar_holm.csv"))
    seeds = [float(r["recall@5%"]) for r in rows(res / "seed_stability.csv") if r["model"] == "GBM"]
    line(f"GBM qua {len(seeds)} seed", f"{num(statistics.mean(seeds))} ± {num(statistics.stdev(seeds))}", rel(res / "seed_stability.csv"))
    shap = rows(res / "shap_importance.csv")[:3]
    line("SHAP: 3 đặc trưng mạnh nhất", ", ".join(f"{r['feature']} {num(r['mean_abs_shap'])}" for r in shap), rel(res / "shap_importance.csv"))

    # ---------------- slide 8: 5 datasets
    print("\n[Slide 8] Mô hình giữ nguyên, chạy trên 5 tập (Recall@5%)")
    met = rows(cross / "cross_dataset_metrics.csv")
    for dname in sorted(ds):
        sub = {r["policy"]: float(r["recall@5%"]) for r in met if r["dataset"] == dname}
        rank = sorted(sub.values(), reverse=True).index(sub["GBM"]) + 1
        best = max(sub, key=sub.get)
        line(f"{dname}: {SHORT.get(dname, ds[dname]['description'][:30])}", f"GBM {num(sub['GBM'])} (hạng {rank}/{len(sub)}, nhất: {best})",
             rel(cross / "cross_dataset_metrics.csv"))
    print("\nXem top 10 CVE mô hình đề nghị vá: python -X utf8 src/final/demo_final.py --top 10\n")


if __name__ == "__main__":
    main()
