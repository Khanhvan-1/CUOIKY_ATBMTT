import copy
import gzip
import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from core import ROOT, inside, load_config, mcnemar_exact, metrics, number, ranked, score, sha256, validate_records, wilson, workload, write_csv
from evaluate import evaluate
from prepare_data import build
from run_pipeline import verify_manifest


def example(cve="CVE-2026-0001", **changes):
    row = {"cve": cve, "published": "2026-01-01T00:00:00Z", "last_modified": "2026-06-01T00:00:00Z", "cvss": 8, "cvss_normalized": .8, "cvss_version": "3.1", "epss_17_06": .2, "epss_percentile_17_06": .9, "kev_before_cutoff": 0, "future_kev": 1, "kev_date_added": "2026-07-01", "cvss_modified_after_cutoff": 0}
    row.update(changes)
    return row


class MetricsTests(unittest.TestCase):
    def test_known_recall_and_ndcg(self):
        result = metrics([0, 1, 0, 1], 2)
        self.assertEqual(result["recall_at_k"], .5)
        self.assertAlmostEqual(result["ndcg_at_k"], (1/math.log2(3))/(1+1/math.log2(3)))

    def test_perfect_ranking(self):
        self.assertEqual(metrics([1, 1, 0], 10)["ndcg_at_k"], 1)

    def test_no_positives_is_unavailable(self):
        self.assertIsNone(metrics([0, 0], 2)["recall_at_k"])
        self.assertIsNone(workload([0, 0]))

    def test_workload_rounds_up_and_counts_from_one(self):
        self.assertEqual(workload([0, 1, 0, 1, 1]), 4)

    def test_invalid_labels_and_targets(self):
        for call in (lambda: metrics([2], 1), lambda: metrics([1], 0), lambda: workload([1], 0), lambda: workload([.5])):
            with self.assertRaises(ValueError):
                call()

    def test_wilson_boundaries(self):
        lo, hi = wilson(0, 24)
        self.assertAlmostEqual(lo, 0)
        self.assertGreater(hi, 0)
        self.assertAlmostEqual(wilson(24, 24)[1], 1)

    def test_exact_paired_test(self):
        self.assertEqual(mcnemar_exact(0, 0), 1)
        self.assertEqual(mcnemar_exact(0, 4), .125)


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.config = load_config()

    def test_nan_infinity_out_of_range(self):
        for value in ("nan", "inf", "-inf", "1.1", "-1"):
            with self.assertRaises(ValueError):
                number(value, 0, 1)

    def test_duplicate_or_malformed_identifier(self):
        for rows in ([example(), example()], [example("=cmd()")]):
            with self.assertRaises(ValueError):
                validate_records(rows, self.config)

    def test_after_cutoff_and_wrong_labels(self):
        for row in (example(published="2026-06-18"), example(kev_before_cutoff=1), example(future_kev=.5), example(cvss_normalized=.9), example(last_modified="2026-07-01")):
            with self.assertRaises(ValueError):
                validate_records([row], self.config)

    def test_cutoff_is_inclusive_and_end_exclusive_after_day(self):
        historical = example(kev_date_added="2026-06-17", kev_before_cutoff=1, future_kev=0)
        end_day = example("CVE-2026-0002", kev_date_added="2026-09-24")
        too_late = example("CVE-2026-0003", kev_date_added="2026-09-25", future_kev=0)
        self.assertEqual(len(validate_records([historical, end_day, too_late], self.config)), 3)

    def test_future_label_cannot_change_score_or_order(self):
        weights = self.config["ranking"]["policies"]["CVSS_EPSS_KEV"]
        rows = [example(), example("CVE-2026-0002", cvss_normalized=.9)]
        altered = [dict(row, future_kev=1-row["future_kev"], kev_date_added="2099-01-01") for row in rows]
        self.assertEqual([r["cve"] for r in ranked(rows, weights, 42)], [r["cve"] for r in ranked(altered, weights, 42)])
        self.assertEqual(score(rows[0], weights), score(altered[0], weights))

    def test_tie_break_independent_of_input_order(self):
        rows = [example(f"CVE-2026-{i:04d}") for i in range(10)]
        weights = {"cvss_weight": 1}
        self.assertEqual(ranked(rows, weights, 42), ranked(list(reversed(rows)), weights, 42))

    def test_bad_weights(self):
        for weights in ({"cvss_weight": 2}, {"future_kev": 1}, {"cvss_weight": .2}):
            with self.assertRaises(ValueError):
                ranked([example()], weights, 42)

    def test_paper_product_uses_probability(self):
        self.assertAlmostEqual(score(example(), {"kind":"cvss_times_epss_probability"}), .16)

    def test_path_traversal(self):
        with self.assertRaises(ValueError):
            inside(ROOT, "../outside.csv")

    def test_manifest_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"sample.csv").write_text("original", encoding="utf-8")
            write_csv(root/"data_manifest.csv", [{"file":"sample.csv", "sha256":sha256(root/"sample.csv")}])
            self.assertEqual(len(verify_manifest(root)), 1)
            (root/"sample.csv").write_text("altered", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_manifest(root)


class IntegrationTests(unittest.TestCase):
    def test_raw_to_results_and_empty_positive_cohort(self):
        config = load_config()
        config["sources"] = {"nvd":["nvd.json"], "epss":"epss.csv.gz", "kev":"kev.csv"}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cve = {"id":"CVE-2026-0001", "published":"2026-01-01", "lastModified":"2026-07-01", "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8}}]}}
            (root/"nvd.json").write_text(json.dumps({"vulnerabilities":[{"cve":cve}]}), encoding="utf-8")
            with gzip.open(root/"epss.csv.gz", "wt", encoding="utf-8") as stream:
                stream.write("#model_version:test,score_date:2026-06-17T12:00:00Z\ncve,epss,percentile\nCVE-2026-0001,0.2,0.9\n")
            write_csv(root/"kev.csv", [{"cveID":"CVE-2026-0001", "dateAdded":"2026-07-01"}])
            rows, audit = build(config, root/"prepared", root)
            self.assertEqual(audit["candidate_count"], 1)
            self.assertEqual(audit["future_modified"], 1)
            evaluate(rows, config, root/"results")
            self.assertIn("not_evaluable_no_positive_labels", (root/"results/cohort_status.csv").read_text(encoding="utf-8-sig"))
            self.assertTrue((root/"results/paired_tests.csv").exists())
            config["cutoff_date"] = "2026-06-01"
            with self.assertRaisesRegex(ValueError, "EPSS header date"):
                build(config, root/"wrong", root)


if __name__ == "__main__":
    unittest.main()
