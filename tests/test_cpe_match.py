"""Unit tests for the offline CPE -> CVE matcher (src/final/cpe_match.py).

The small cpeMatch dictionaries below are copied from real NVD feed entries
(CVE-2024-50349 git, CVE-2018-14040 bootstrap quoted in the paper's Appendix 3);
the last test runs on the real downloaded feed when it is present.
"""
import os
import sys
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src", "final"))

import cpe_match as C  # noqa: E402


def cve(cid, published, *matches):
    return {"id": cid, "published": published,
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(matches)}]}]}


class TestParse(unittest.TestCase):
    def test_uri_and_fs(self):
        self.assertEqual(C.parse_cpe("cpe:/a:microsoft:internet_information_services:10.0"),
                         ("a", "microsoft", "internet_information_services", "10.0"))
        self.assertEqual(C.parse_cpe("cpe:2.3:a:getbootstrap:bootstrap:4.0.0:alpha:*:*:*:*:*:*"),
                         ("a", "getbootstrap", "bootstrap", "4.0.0"))
        self.assertEqual(C.parse_cpe("cpe:/a:jquery:jquery")[3], None)          # nonversioned
        self.assertEqual(C.parse_cpe("cpe:2.3:a:git:git:*:*:*:*:*:*:*:*")[3], None)

    def test_version_order(self):
        self.assertLess(C.vkey("1.9"), C.vkey("1.10"))
        self.assertLess(C.vkey("2.44.2"), C.vkey("2.44.3"))
        self.assertEqual(C.vkey("4.1.2"), C.vkey("4.1.2"))


class TestMatch(unittest.TestCase):
    def setUp(self):
        self.ix = C.CpeIndex()
        # bootstrap < 4.1.2 (CVE-2018-14040 style range)
        self.ix.add_cve(cve("CVE-T-1", "2018-07-13T14:29:00", {"vulnerable": True,
                        "criteria": "cpe:2.3:a:getbootstrap:bootstrap:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.1.2"}))
        # git [2.45.0, 2.45.3)
        self.ix.add_cve(cve("CVE-T-2", "2025-01-14T19:15:00", {"vulnerable": True,
                        "criteria": "cpe:2.3:a:git:git:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.45.0",
                        "versionEndExcluding": "2.45.3"}))
        # concrete version, and a non-vulnerable platform entry that must be ignored
        self.ix.add_cve(cve("CVE-T-3", "2026-03-01T00:00:00",
                            {"vulnerable": True, "criteria": "cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*"},
                            {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}))

    def test_range_bounds(self):
        self.assertEqual(self.ix.match("cpe:/a:getbootstrap:bootstrap:3.3.7"), ["CVE-T-1"])
        self.assertEqual(self.ix.match("cpe:/a:getbootstrap:bootstrap:4.1.2"), [])      # excluding bound
        self.assertEqual(self.ix.match("cpe:/a:git:git:2.45.0"), ["CVE-T-2"])           # including bound
        self.assertEqual(self.ix.match("cpe:/a:git:git:2.45.3"), [])
        self.assertEqual(self.ix.match("cpe:/a:git:git:2.44.9"), [])

    def test_concrete_and_case(self):
        self.assertEqual(self.ix.match("cpe:/a:Microsoft:Internet_Information_Services:10.0"), ["CVE-T-3"])
        self.assertEqual(self.ix.match("cpe:/a:microsoft:internet_information_services:8.5"), [])
        self.assertEqual(self.ix.match("cpe:/o:microsoft:windows:10"), [])              # vulnerable=false ignored

    def test_nonversioned_omitted_like_paper(self):
        self.assertEqual(self.ix.match("cpe:/a:getbootstrap:bootstrap"), [])
        self.assertEqual(self.ix.match("cpe:/a:getbootstrap:bootstrap", allow_nonversioned=True), ["CVE-T-1"])

    def test_point_in_time(self):
        cut = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(self.ix.match("cpe:/a:microsoft:internet_information_services:10.0", as_of=cut), [])
        self.assertEqual(self.ix.match("cpe:/a:git:git:2.45.1", as_of=cut), ["CVE-T-2"])


class TestRealFeed(unittest.TestCase):
    FEED = os.path.join(ROOT, "data", "extra", "nvd", "nvdcve-2.0-2024.json.gz")

    @unittest.skipUnless(os.path.exists(FEED), "NVD 2024 feed not downloaded")
    def test_real_concrete_criteria_match_themselves(self):
        ix = C.CpeIndex().load_feed(self.FEED)
        self.assertGreater(ix.n_entries, 100000)
        checked = 0
        small = [rows for rows in ix.idx.values() if len(rows) <= 20]      # keep the test fast
        for rows in small[:2000]:
            for cid, _, m in rows:
                if C.parse_cpe(m["criteria"])[3] is not None:
                    self.assertIn(cid, ix.match(m["criteria"]))
                    checked += 1
        self.assertGreater(checked, 500)


if __name__ == "__main__":
    unittest.main()
