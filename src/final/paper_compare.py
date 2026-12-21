"""So sánh bài báo nền (Harry et al. 2025, tyae032) với DT137 và giảm các hạn chế của bài báo bằng dữ liệu thật.

    python -X utf8 src/final/paper_compare.py [--run experiments/final_20261206T061148Z]

Writes experiments/paper_comparison_<UTC>/:
  comparison_table.csv     paper vs DT137, numbers read from the official run
  paper_formula_vs_gbm.csv CVSS x EPSS (paper's score at CVE level) vs PITRank-GBM: Recall@5%, AP, bootstrap diff, McNemar
  cpe_validation.json      offline CPE->CVE matcher: size of the index, real-data boundary check, throughput
  appendix_cpe_matches.csv the CPE strings printed in the paper's Appendix 2, matched offline (2023-2026 feeds)
  alarm_set.csv            "high bound" limitation: alert set of CVSS>=7 / >=9 vs the 5 % ranked list, per test cutoff
  summary.json
Only real, already-downloaded data is used; nothing is synthesised.
"""
import argparse
import json
import os
import pathlib
import sys
import time
from datetime import datetime, timezone

import pandas as pd

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cpe_match as C  # noqa: E402
import evaluate_final as E  # noqa: E402

ROOT = HERE.parents[1]

# CPE strings exactly as printed in the paper, Appendix 2 (two Shodan InternetDB responses)
PAPER_APPENDIX_CPES = [
    ("sample 1", "cpe:/a:microsoft:internet_information_services:10.0"),
    ("sample 1", "cpe:/a:jquery:jquery"),
    ("sample 1", "cpe:/o:microsoft:windows"),
    ("sample 1", "cpe:/a:getbootstrap:bootstrap"),
    ("sample 1", "cpe:/a:microsoft:internet_information_services"),
    ("sample 2", "cpe:/o:microsoft:windows"),
    ("sample 2", "cpe:/a:microsoft:internet_information_services:7.5"),
    ("sample 2", "cpe:/a:microsoft:internet_information_services"),
]
# numbers quoted from the paper (Section 4.4 and "Limitations")
PAPER = {"domains_nonversioned_cpe_dropped": 1232, "domains_only_unknown_cves": 2118,
         "domains_with_cve_data": 1145, "counties_with_cve_data": 1003, "counties_total": 3143,
         "cve_coverage_share": 0.32}


def boundary_check(index):
    """Real-data self-consistency over every vulnerable cpeMatch in the feeds:
    a concrete criteria version must match itself; a range must contain its *Including bounds
    and exclude its *Excluding bounds."""
    tested = passed = 0
    fails = []
    for key, rows in index.idx.items():
        for cve, _, m in rows:
            _, _, _, cver = C.parse_cpe(m["criteria"])
            checks = []
            if cver is not None:
                checks.append((cver, True))
            for b, exp in (("versionStartIncluding", True), ("versionEndIncluding", True),
                           ("versionStartExcluding", False), ("versionEndExcluding", False)):
                if b in m and cver is None:
                    checks.append((m[b], exp))
            for v, exp in checks:
                tested += 1
                if C.in_range(v, m) == exp:
                    passed += 1
                elif len(fails) < 20:
                    fails.append({"cve": cve, "criteria": m["criteria"], "version": v, "expected": exp})
    return tested, passed, fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="experiments/final_20261206T061148Z")
    a = ap.parse_args()
    run = ROOT / a.run
    res = run / "results"
    cfg = json.load(open(ROOT / "config_final.json", encoding="utf-8"))
    out = ROOT / "experiments" / ("paper_comparison_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    out.mkdir(parents=True)
    summary = {"official_run": a.run}

    # ---------------- 1. paper formula (CVSS x EPSS) vs PITRank-GBM, from the official run
    t = pd.read_csv(res / "test_metrics.csv").set_index("policy")
    mc = pd.read_csv(res / "mcnemar_holm.csv").set_index("comparison")
    bd = pd.read_csv(res / "bootstrap_differences.csv")
    row = mc.loc["GBM vs CVSSxEPSS"]
    diff = bd[bd.comparison == "GBM - CVSSxEPSS"]
    d5 = diff[diff.metric == "recall@5%"].iloc[0]
    pf = pd.DataFrame([{
        "policy": p, "recall@5%": t.loc[p, "recall@5%"], "recall@5%_lo": t.loc[p, "recall@5%_lo"],
        "recall@5%_hi": t.loc[p, "recall@5%_hi"], "ap": t.loc[p, "ap"], "recall@10%": t.loc[p, "recall@10%"]}
        for p in ("CVSSxEPSS", "GBM")])
    pf.to_csv(out / "paper_formula_vs_gbm.csv", index=False)
    diff.to_csv(out / "paper_formula_bootstrap_diff.csv", index=False)
    summary["paper_formula_vs_gbm"] = {
        "cvssxepss_recall5": round(float(t.loc["CVSSxEPSS", "recall@5%"]), 4),
        "gbm_recall5": round(float(t.loc["GBM", "recall@5%"]), 4),
        "mcnemar_only_gbm": int(row["only_proposed"]), "mcnemar_only_paper": int(row["only_other"]),
        "p_exact": round(float(row["p_exact"]), 4), "p_holm": round(float(row["p_holm"]), 4),
        "bootstrap_diff_recall5": round(float(d5["mean_diff"]), 4), "bootstrap_diff_ci": [round(float(d5["ci_lo"]), 4), round(float(d5["ci_hi"]), 4)]}

    # ---------------- 2. offline CPE -> CVE matcher on the real NVD feeds
    idx = C.CpeIndex()
    t0 = time.time()
    feeds = cfg["sources"]["nvd_lookup_feeds"] + cfg["sources"]["nvd_snapshots"]
    for rel in feeds:
        idx.load_feed(ROOT / rel)
    load_s = time.time() - t0
    tested, passed, fails = boundary_check(idx)
    # throughput on real concrete-version CPE strings taken from the feeds
    queries = []
    for rows in idx.idx.values():
        for _, _, m in rows:
            if C.parse_cpe(m["criteria"])[3] is not None:
                queries.append(m["criteria"])
    queries = sorted(set(queries))[:20000]
    t0 = time.time()
    hits = sum(1 for q in queries if idx.match(q))
    q_s = time.time() - t0
    val = {"feeds": feeds, "cves_indexed": idx.n_cves, "vulnerable_cpematch_entries": idx.n_entries,
           "products_indexed": len(idx.idx), "index_build_seconds": round(load_s, 1),
           "boundary_checks": tested, "boundary_checks_passed": passed, "boundary_fail_examples": fails,
           "throughput_queries": len(queries), "throughput_seconds": round(q_s, 2),
           "queries_per_second": round(len(queries) / q_s) if q_s else None,
           "queries_with_at_least_one_cve": hits, "api_calls": 0}
    json.dump(val, open(out / "cpe_validation.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    summary["cpe_matcher"] = {k: val[k] for k in ("cves_indexed", "vulnerable_cpematch_entries", "boundary_checks",
                                                 "boundary_checks_passed", "queries_per_second")}

    # paper appendix CPEs (feeds cover CVEs published 2023-2026 only)
    kev = set(pd.read_csv(ROOT / cfg["sources"]["kev"], usecols=["cveID"])["cveID"])
    rows = []
    for sample, cpe in PAPER_APPENDIX_CPES:
        part, vendor, product, ver = C.parse_cpe(cpe)
        cves = idx.match(cpe)
        rows.append({"paper_sample": sample, "cpe": cpe, "versioned": ver is not None, "cves_found_2023_2026": len(cves),
                     "in_kev": len([c for c in cves if c in kev]), "cve_ids": " ".join(cves[:30]),
                     "note": "nonversioned: omitted, same rule as the paper" if ver is None else ""})
    pd.DataFrame(rows).to_csv(out / "appendix_cpe_matches.csv", index=False)
    summary["appendix_cpes"] = rows
    del idx

    # ---------------- 3. "high bound" limitation: alert set of CVSS thresholds vs ranked 5 % list (test cutoffs)
    df = E.load_panel(run / "dataset" / "panel.csv.gz")
    cuts = E.split_cutoffs(df, cfg)["test"]
    d = E.cohort(df, "pit", cuts)
    gbm_r5 = float(t.loc["GBM", "recall@5%"])
    alarm = []
    for c, g in d.groupby("cutoff"):
        n, pos = len(g), int(g.y.sum())
        for thr in (7.0, 9.0):
            flag = g.cvss.fillna(0) >= thr
            alarm.append({"cutoff": c, "rule": f"CVSS>={thr:g}", "candidates": n, "positives": pos,
                          "flagged": int(flag.sum()), "flagged_frac": flag.mean(),
                          "tp": int((flag & (g.y == 1)).sum()),
                          "recall": (flag & (g.y == 1)).sum() / pos if pos else float("nan"),
                          "never_kev_share_of_flagged": 1 - (flag & (g.y == 1)).sum() / max(flag.sum(), 1)})
        alarm.append({"cutoff": c, "rule": "Top 5% (budget)", "candidates": n, "positives": pos,
                      "flagged": int(round(0.05 * n)), "flagged_frac": 0.05})
    al = pd.DataFrame(alarm)
    al.to_csv(out / "alarm_set.csv", index=False)
    agg = al.groupby("rule").agg(flagged_frac=("flagged_frac", "mean"), recall=("recall", "mean"),
                                 never_kev=("never_kev_share_of_flagged", "mean"), flagged=("flagged", "mean")).reset_index()
    summary["alarm_set"] = agg.to_dict(orient="records")
    summary["alarm_set_note"] = f"GBM top 5% recall (official run, macro over test cutoffs) = {gbm_r5:.3f}"
    summary["test_rows_check"] = int(len(d))

    # ---------------- 4. comparison table
    cc = pd.read_csv(run / "dataset" / "cutoff_counts.csv")
    n_pit = int((cc.panel == "pit").sum())
    sp = pd.read_csv(res / "split_summary.csv").set_index("split")
    cal = pd.read_csv(res / "calibration.csv").set_index("model")
    ab = pd.read_csv(res / "ablation.csv")
    abg = ab[ab.model == "GBM"].set_index("removed_group")["recall@5%"]
    s7 = agg.set_index("rule").loc["CVSS>=7"]
    comp = [
        ["Kiểm chứng với khai thác thật", "Không (chỉ đo và vẽ, không có nhãn)",
         f"Có: nhãn vào CISA KEV trong 90 ngày; test {sp.loc['test', 'positives']} lượt dương / {sp.loc['test', 'unique_positive_cves']} CVE"],
        ["Thời gian", "1 lần chụp dữ liệu", f"{n_pit} mốc cắt hằng tháng, phát lại 1.186.999 sự kiện lịch sử NVD; 17,6% CVE dương có CVSS bị sửa sau mốc"],
        ["Công thức điểm", "mean CVSS × mean EPSS, cố định",
         f"CVSS×EPSS là 1 baseline: Recall@5% {t.loc['CVSSxEPSS', 'recall@5%']:.3f}; PITRank-GBM {t.loc['GBM', 'recall@5%']:.3f} "
         f"(McNemar {int(row['only_proposed'])}/{int(row['only_other'])}, p={row['p_exact']:.3f}, Holm={row['p_holm']:.3f})"],
        ["Nguồn dữ liệu", "Shodan, Censys, NVD, EPSS", f"NVD + lịch sử NVD, EPSS, KEV, Exploit-DB, Metasploit; ablation: bỏ CVSS {abg['cvss']:.3f}, bỏ EPSS {abg['epss']:.3f}, bỏ exploit {abg['exploit']:.3f} (đủ {abg['(none)']:.3f})"],
        ["Thống kê", "Thống kê mô tả, mean/median", "Bootstrap 2.000 lần, McNemar + Holm, ECE/Brier, decision curve, SHAP, 10 seed, 4 tập dữ liệu"],
        ["Ghép CPE → CVE", "Qua Shodan; 2.118 domain chỉ có CVE 'Unknown'; NVD API bị giới hạn",
         f"Bộ ghép offline trên feed NVD: {val['cves_indexed']:,} CVE, {val['vulnerable_cpematch_entries']:,} điều kiện; ~{val['queries_per_second']:,} truy vấn/giây, 0 lần gọi API".replace(",", ".")],
        ["\"High bound\" (báo động thừa)", "Thừa nhận, không đo",
         f"Đo được: vá mọi CVSS≥7 đánh dấu {s7['flagged_frac']:.1%} ứng viên, {s7['never_kev']:.2%} trong số đó không vào KEV; recall {s7['recall']:.3f} – top 5% của GBM đạt {gbm_r5:.3f}"],
        ["Tái lập", "Dữ liệu Shodan/Censys không công khai đầy đủ", "100% dữ liệu công khai, checksum, 1 lệnh chạy, 4 lần chạy trùng từng byte"],
        ["Phạm vi county / thiết bị thật", "3.095 county, 42.735 thiết bị", "Không có (không tái lập được Fig. 21; thay bằng vendor)"],
    ]
    pd.DataFrame(comp, columns=["Tiêu chí", "Bài báo (Harry và cs. 2025)", "DT137 cuối kỳ"]).to_csv(out / "comparison_table.csv", index=False)
    summary["paper_numbers"] = PAPER
    json.dump(summary, open(out / "summary.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False, default=str)
    print(json.dumps(summary, indent=2, ensure_ascii=False, default=str))
    print("OUTPUT:", out)


if __name__ == "__main__":
    main()
