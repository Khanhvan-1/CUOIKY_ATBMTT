"""Unit tests for the final-term code (src/final). Focus: no future leakage.

The small event dictionaries below are test inputs that mimic the NVD history
format so the logic can be checked; they are never used as research data.
"""
import glob
import gzip
import csv
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))

import cvss_calc as C  # noqa: E402
import metrics_final as M  # noqa: E402
import pit_build as P  # noqa: E402

CFG = json.load(open(os.path.join(ROOT, "config_final.json"), encoding="utf-8"))


def ev(cve, name, created, details=(), src="cna@example.org"):
    return {"cveId": cve, "eventName": name, "created": created, "sourceIdentifier": src, "details": list(details)}


class TestCvss(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(C.normalize_vector("NIST: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(C.normalize_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(C.normalize_vector("(AV:N/AC:L/Au:S/C:P/I:P/A:P)"), "AV:N/AC:L/Au:S/C:P/I:P/A:P")
        self.assertEqual(C.normalize_vector("AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X"),
                         "AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N")

    def test_v3_spec_values(self):
        # reference scores from the FIRST CVSS v3.1 specification / calculator
        self.assertEqual(C.score_v3("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(C.score_v3("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(C.score_v3("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 8.8)
        self.assertEqual(C.score_v3("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(C.score_v3("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertEqual(C.score_v3("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_v2_spec_values(self):
        self.assertEqual(C.score_v2("AV:N/AC:L/Au:N/C:P/I:P/A:P"), 7.5)
        self.assertEqual(C.score_v2("AV:N/AC:L/Au:N/C:C/I:C/A:C"), 10.0)
        self.assertEqual(C.score_v2("AV:N/AC:M/Au:N/C:N/I:P/A:N"), 4.3)

    def test_v4_requires_lookup(self):
        v = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        self.assertIsNone(C.base_score("4.0", v))
        self.assertEqual(C.base_score("4.0", v, {("4.0", v): 9.3}), 9.3)


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.states, self.stats = {}, __import__("collections").Counter()
        cve = "CVE-2025-0001"
        self.events = [
            ev(cve, "New CVE Received", "2025-01-10T00:00:00.000",
               [{"action": "Added", "type": "CVSS V3.1", "newValue": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]),
            ev(cve, "Initial Analysis", "2025-01-20T00:00:00.000",
               [{"action": "Added", "type": "CVSS V3.1", "newValue": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                {"action": "Added", "type": "Reference Type", "newValue": "x: https://e.org/poc Types: Exploit"}],
               src=P.NVD_SOURCE),
            ev(cve, "CVE Modified", "2025-03-05T00:00:00.000",
               [{"action": "Removed", "type": "CVSS V3.1", "oldValue": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
                {"action": "Added", "type": "CVSS V3.1", "newValue": "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"},
                {"action": "Added", "type": "SSVC", "newValue": {"options": [{"exploitation": "active"}, {"automatable": "no"}, {"technicalImpact": "total"}]}}]),
        ]

    def _replay_until(self, T):
        snaps = {}
        for e in self.events:
            t = P.utc(e["created"])
            if t >= T and T not in snaps:
                snaps[T] = True
                break
            P.apply_change(self.states, e, self.stats)
        return self.states.get("CVE-2025-0001")

    def test_state_before_any_event_absent(self):
        self.assertIsNone(self._replay_until(P.utc("2025-01-05")))

    def test_cvss_uses_only_past_events(self):
        st = self._replay_until(P.utc("2025-01-15"))
        ver, score, vec, src = P.state_cvss(st, {})
        self.assertEqual((ver, score), ("3.1", 8.8))   # CNA vector only; NVD analysis is in the future
        self.assertFalse(st.analyzed)
        self.assertEqual(st.exploit_urls, set())

    def test_nvd_vector_preferred_after_analysis(self):
        st = self._replay_until(P.utc("2025-02-01"))
        self.assertEqual(P.state_cvss(st, {})[1], 9.8)
        self.assertTrue(st.analyzed)
        self.assertEqual(len(st.exploit_urls), 1)
        self.assertIsNone(st.ssvc)                     # SSVC arrives in March

    def test_later_change_applied_only_after(self):
        st = self._replay_until(P.utc("2025-04-01"))
        self.assertEqual(P.state_cvss(st, {})[1], 9.8)  # NVD vector still present, CNA changed
        self.assertNotIn(("3.1", "cna@example.org"), [k for k, v in st.vectors.items() if v.startswith("AV:N/AC:L/PR:L")])
        self.assertEqual(st.ssvc, (2, 0, 1))

    def test_replay_calls_cutoff_before_event(self):
        tmp = os.path.join(ROOT, "tests", "_tmp_history.json")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"cveChanges": [{"change": e} for e in self.events]}, f)
        seen = {}

        def on_cut(T, states):
            st = states.get("CVE-2025-0001")
            seen[T.date().isoformat()] = None if st is None else P.state_cvss(st, {})[1]
        try:
            _, _, pending = P.replay([tmp], [P.utc("2025-01-01"), P.utc("2025-02-01"), P.utc("2025-06-01")], on_cut, log=lambda *_: None)
        finally:
            os.remove(tmp)
        self.assertEqual(seen, {"2025-01-01": None, "2025-02-01": 9.8})
        self.assertEqual(len(pending), 1)            # cutoff after the last event is handled by the caller


class TestEvidenceAndLabels(unittest.TestCase):
    def test_count_before_is_strict(self):
        d = [P.utc("2025-01-01"), P.utc("2025-02-01"), P.utc("2025-03-01")]
        self.assertEqual(P.count_before(d, P.utc("2025-02-01")), 1)
        self.assertEqual(P.count_before(d, P.utc("2025-02-01T00:00:01")), 2)

    def test_month_cutoffs(self):
        c = P.month_cutoffs("2025-11-01", "2026-02-01")
        self.assertEqual([x.date().isoformat() for x in c], ["2025-11-01", "2025-12-01", "2026-01-01", "2026-02-01"])

    def test_split_embargo(self):
        w = timedelta(days=CFG["label_windows_days"]["primary"])
        tr_end, va0 = P.utc(CFG["split"]["train"][1]), P.utc(CFG["split"]["validation"][0])
        va_end, te0 = P.utc(CFG["split"]["validation"][1]), P.utc(CFG["split"]["test"][0])
        self.assertLessEqual(tr_end + w, va0, "train labels overlap validation")
        self.assertLessEqual(va_end + w, te0, "validation labels overlap test")


class TestMetrics(unittest.TestCase):
    def test_recall_ap_workload(self):
        m = M.metrics_from_ranks(np.array([0, 3]), n=10, n_pos=2, budgets=[0.1, 0.5], ks=[1, 4])
        self.assertEqual(m["recall@10%"], 0.5)
        self.assertEqual(m["recall@50%"], 1.0)
        self.assertEqual(m["recall@4"], 1.0)
        self.assertAlmostEqual(m["ap"], (1 / 1 + 2 / 4) / 2)
        self.assertEqual(m["workload50"], 1)
        self.assertAlmostEqual(m["ndcg@1"], 1.0)

    def test_tie_bounds(self):
        scores = np.array([1, 1, 1, 1, 0.0])
        y = np.array([0, 0, 0, 1, 0])
        tb = M.tie_bounds(scores, y, [0.2], [1])
        self.assertEqual((tb["recall@1_min"], tb["recall@1_max"]), (0.0, 1.0))
        self.assertEqual(tb["tieblock@20%_size"], 4)

    def test_bootstrap_centered(self):
        rng = np.random.default_rng(1)
        y = (rng.random(3000) < 0.02).astype(int)
        s = y * 1.0 + rng.normal(0, 1, 3000)
        cves = np.array([f"CVE-2025-{i:05d}" for i in range(3000)])
        point = M.evaluate_scores(s, y, cves, [0.05], [10], 42)["recall@5%"]
        boot = M.PairedBootstrap([(y, cves)], 200, 7).run({"a": [s], "b": [-s]}, [0.05], [10], 42)
        lo, hi = M.ci(boot["a"]["recall@5%"])
        self.assertTrue(lo <= point <= hi)
        self.assertGreater(boot["a"]["recall@5%"].mean(), boot["b"]["recall@5%"].mean())

    def test_holm_and_mcnemar(self):
        np.testing.assert_allclose(M.holm([0.01, 0.04, 0.03]), [0.03, 0.06, 0.06])
        self.assertAlmostEqual(M.mcnemar_exact(0, 5), 0.0625)
        self.assertEqual(M.mcnemar_exact(0, 0), 1.0)

    def test_calibration_perfect(self):
        summ, _ = M.calibration(np.array([0.0, 0.0, 1.0, 1.0]), np.array([0, 0, 1, 1]))
        self.assertEqual(summ["ece"], 0.0)
        self.assertEqual(summ["brier"], 0.0)


def latest_panel():
    runs = sorted(glob.glob(os.path.join(ROOT, "experiments", "final_*", "dataset", "panel.csv.gz")))
    return runs[-1] if runs else None


class TestPanelNoLeakage(unittest.TestCase):
    """Checks on the most recent real panel, if one has been built."""

    @classmethod
    def setUpClass(cls):
        cls.path = latest_panel()
        if not cls.path:
            raise unittest.SkipTest("no panel built yet")
        cls.rows = []
        with gzip.open(cls.path, "rt", encoding="utf-8") as f:
            for i, r in enumerate(csv.DictReader(f)):
                if i % 50 == 0:
                    cls.rows.append(r)

    def test_received_before_cutoff(self):
        for r in self.rows:
            if r["panel"] == "legacy":
                continue
            self.assertLess(P.utc(r["received"]), P.utc(r["cutoff"]) if r["panel"] == "pit" else P.utc("2026-06-18"))

    def test_kev_flags_consistent(self):
        for r in self.rows:
            T = P.utc(r["cutoff"]) if r["panel"] != "midterm" else P.utc("2026-06-18")
            kd = P.utc(r["kev_date"]) if r["kev_date"] else None
            self.assertEqual(int(r["kev_before"]), int(kd is not None and kd < T))
            if r["label_90"] != "":
                self.assertEqual(int(r["label_90"]), int(kd is not None and T <= kd < T + timedelta(days=90)))

    def test_label_never_set_when_kev_before(self):
        for r in self.rows:
            if r["kev_before"] == "1" and r["label_90"] != "":
                self.assertEqual(r["label_90"], "0")


if __name__ == "__main__":
    unittest.main()
