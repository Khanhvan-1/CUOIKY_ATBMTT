"""Controlled matrix: fixed policies, all seeds, uncertainty and audit outputs."""
import argparse
import math
import statistics
import time
from collections import defaultdict
from pathlib import Path
from core import ROOT, load_config, mcnemar_exact, metrics, ranked, read_csv, score, validate_records, wilson, workload, write_csv, write_json


def evaluate(rows, config, output):
    rows = validate_records(rows, config)
    output = Path(output)
    policies = dict(config["ranking"]["policies"])
    policies.update(config["weight_sensitivity"]["variants"])
    policies.update(config["additional_policies"])
    cohorts = {
        "all_candidates": rows,
        "unknown_at_cutoff": [r for r in rows if not r["kev_before_cutoff"]],
        "not_modified_after_cutoff": [r for r in rows if not r["cvss_modified_after_cutoff"]],
    }
    values, workloads, tops, positives, intervals, timing, statuses = [], [], [], [], [], [], []
    hit_sets = {}
    for cohort, records in cohorts.items():
        n = sum(r["future_kev"] for r in records)
        statuses.append({"cohort": cohort, "candidate_count": len(records), "positive_count": n, "status": "ok" if n else "not_evaluable_no_positive_labels"})
        if not n:
            # A zero-positive cohort is undefined, never a spurious zero-recall success.
            continue
        for seed in config["ranking"]["seeds"]:
            for policy, weights in policies.items():
                start = time.perf_counter()
                ordered = ranked(records, weights, seed)
                labels = [r["future_kev"] for r in ordered]
                base = {"cohort": cohort, "seed": seed, "policy": policy}
                for k in config["ranking"]["k_values"]:
                    value = metrics(labels, k)
                    values.append({**base, "k": k, **value})
                    low, high = wilson(value["future_kev_in_top_k"], n)
                    intervals.append({**base, "k": k, "estimate": value["recall_at_k"], "low_95": low, "high_95": high, "method": "Wilson; CVE independence assumption; conditional on supplied snapshot"})
                    hit_sets[cohort, seed, policy, k] = {r["cve"] for r in ordered[:k] if r["future_kev"]}
                workloads.append({**base, "target_recall": .5, "workload_cves": workload(labels), "candidate_count": len(records)})
                for rank, row in enumerate(ordered, 1):
                    record = {**base, "rank": rank, "cve": row["cve"], "score": score(row, weights), "cvss": row["cvss"], "epss": row["epss_17_06"], "epss_percentile": row["epss_percentile_17_06"], "historical_kev": row["kev_before_cutoff"], "future_kev": row["future_kev"], "modified_after_cutoff": row["cvss_modified_after_cutoff"]}
                    if rank <= max(config["ranking"]["k_values"]):
                        tops.append(record)
                    if row["future_kev"]:
                        positives.append(record)
                timing.append({**base, "seconds": time.perf_counter()-start, "candidate_count": len(records)})
    comparisons = []
    for (cohort, seed, policy, k), hit in hit_sets.items():
        if policy == "CVSS":
            continue
        baseline = hit_sets[cohort, seed, "CVSS", k]
        b, c = len(hit-baseline), len(baseline-hit)
        comparisons.append({"cohort": cohort, "seed": seed, "policy": policy, "baseline": "CVSS", "k": k, "policy_only_hits": b, "baseline_only_hits": c, "p_exact": mcnemar_exact(b, c)})
    previous = 0.0
    for i, row in enumerate(sorted(comparisons, key=lambda x: x["p_exact"])):
        previous = max(previous, min(1.0, (len(comparisons)-i)*row["p_exact"]))
        row["p_holm_all_comparisons"] = previous
    groups = defaultdict(list)
    for row in values:
        groups[row["cohort"], row["policy"], row["k"]].append(row)
    summary = []
    for (cohort, policy, k), group in sorted(groups.items()):
        recalls = [r["recall_at_k"] for r in group]
        summary.append({"cohort": cohort, "policy": policy, "k": k, "recall_mean": statistics.mean(recalls), "recall_min": min(recalls), "recall_max": max(recalls), "recall_sd": statistics.stdev(recalls) if len(recalls)>1 else 0, "ndcg_mean": statistics.mean(r["ndcg_at_k"] for r in group), "hits_mean": statistics.mean(r["future_kev_in_top_k"] for r in group)})
    for name, data in (("metrics", values), ("workloads", workloads), ("top_rankings", tops), ("positive_ranks", positives), ("recall_intervals", intervals), ("paired_tests", comparisons), ("ranking_timing", timing), ("cohort_status", statuses), ("summary", summary)):
        if data:
            write_csv(output / f"{name}.csv", data)
    main = {(r["policy"], str(r["k"])): r for r in summary if r["cohort"] == "all_candidates"}
    baseline_reference = ROOT / "tests" / "fixtures" / "legacy_summary.csv"
    regression = []
    if baseline_reference.exists():
        for old in read_csv(baseline_reference):
            key = old["policy"], str(int(float(old["k_num"])))
            if key in main:
                new = main[key]
                regression.append({"policy": key[0], "k": key[1], "recall_difference": new["recall_mean"]-float(old["recall_at_k"]), "ndcg_difference": new["ndcg_mean"]-float(old["ndcg_at_k"]), "matches_within_1e_12": math.isclose(new["recall_mean"],float(old["recall_at_k"]),abs_tol=1e-12) and math.isclose(new["ndcg_mean"],float(old["ndcg_at_k"]),abs_tol=1e-12)})
        if regression:
            write_csv(output / "legacy_comparison.csv", regression)
    write_json(output / "evaluation_notes.json", {
        "score_feature": "Weighted policies use EPSS percentile. CVSS_X_EPSS uses EPSS probability and normalized CVSS as a paper-inspired CVE-level adaptation.",
        "seeds": "Tie-breaking sensitivity only; not independent datasets or CV runs",
        "label": "Addition to KEV within the configured interval, not verified absence/presence of all exploitation",
        "uncertainty": "Wilson intervals per seed; no pooling seeds as independent CVEs. Exact paired tests use observed positive CVEs as units. CVEs may be dependent; p-values are exploratory. Holm correction includes every emitted paired comparison.",
        "temporal_limit": "Current NVD CVSS cannot establish point-in-time severity. lastModified is a record timestamp, not a CVSS-specific timestamp.",
        "ablation": "Compare CVSS_EPSS_625_375 to CVSS_EPSS_KEV to preserve the 5:3 non-KEV weight ratio. unknown_at_cutoff removes known KEV from the candidate queue.",
        "posthoc": "Policies and success criteria documented during repair after old results were visible; no claim of preregistration.",
    })
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "experiments" / "evaluation")
    args = parser.parse_args()
    config = load_config(args.config)
    evaluate(read_csv(args.input or ROOT / config["candidate_dataset"]["file"]), config, args.output)
    print(f"Results: {args.output}")
