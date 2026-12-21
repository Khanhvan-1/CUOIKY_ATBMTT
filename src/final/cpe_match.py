"""Offline CPE -> CVE matcher over NVD JSON 2.0 feeds (`configurations` / `cpeMatch`).

Addresses the CVE-coverage limitation of Harry et al. 2025 (tyae032): Shodan labelled many
versioned CPEs "Unknown" and direct NVD API queries were "infeasible with query limits and token access".
This module answers "which CVEs affect cpe:/a:vendor:product:version" from the downloaded feeds,
without any API call, and can be restricted to CVEs published before a cutoff (point-in-time).

Matching rules (NVD CPE applicability language, simplified):
  * same part / vendor / product (case-insensitive);
  * criteria version is a concrete value  -> equal to the queried version;
  * criteria version is '*' or '-'        -> queried version inside versionStart/End(Including|Excluding);
                                              no bounds at all = every version;
  * only cpeMatch entries with vulnerable=true; AND-platform conditions are ignored (an upper bound,
    the same "high bound" convention as the paper).
A query CPE without a version (nonversioned, e.g. cpe:/a:jquery:jquery) is NOT matched by default,
following the paper's choice to omit nonversioned CPEs.
"""
import gzip
import json
import re
from collections import defaultdict
from datetime import datetime, timezone

_SPLIT = re.compile(r"(?<!\\):")


def parse_cpe(s):
    """cpe:/a:v:p:ver (2.2 URI) or cpe:2.3:a:v:p:ver:... (2.3 FS) -> (part, vendor, product, version|None)."""
    s = s.strip()
    if s.startswith("cpe:2.3:"):
        f = _SPLIT.split(s)
        part, vendor, product = f[2], f[3], f[4]
        ver = f[5] if len(f) > 5 else "*"
    elif s.startswith("cpe:/"):
        f = s[5:].split(":")
        part, vendor, product = f[0], f[1] if len(f) > 1 else "*", f[2] if len(f) > 2 else "*"
        ver = f[3] if len(f) > 3 and f[3] else "*"
    else:
        raise ValueError(f"not a CPE: {s}")
    ver = None if ver in ("*", "-", "") else ver.replace("\\", "")
    return part.lower(), vendor.lower(), product.lower(), ver


def vkey(v):
    """Version sort key: numeric parts compared as numbers, text parts as text (1.10 > 1.9, 2.0.0-beta < 2.0.0 not modelled)."""
    out = []
    for tok in re.split(r"[.\-_+:]", str(v).lower()):
        if tok == "":
            continue
        for sub in re.findall(r"\d+|[a-z]+", tok):
            out.append((0, int(sub), "") if sub.isdigit() else (1, 0, sub))
    return tuple(out)


def in_range(version, m):
    """Is `version` covered by one cpeMatch entry m (dict with criteria + optional bounds)?"""
    _, _, _, cver = parse_cpe(m["criteria"])
    if cver is not None:                       # concrete version in the criteria
        return vkey(cver) == vkey(version)
    k = vkey(version)
    if "versionStartIncluding" in m and k < vkey(m["versionStartIncluding"]):
        return False
    if "versionStartExcluding" in m and k <= vkey(m["versionStartExcluding"]):
        return False
    if "versionEndIncluding" in m and k > vkey(m["versionEndIncluding"]):
        return False
    if "versionEndExcluding" in m and k >= vkey(m["versionEndExcluding"]):
        return False
    return True


def _utc(text):
    t = datetime.fromisoformat(text.replace("Z", ""))
    return t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t


class CpeIndex:
    """(part, vendor, product) -> list of (cve_id, published, cpeMatch dict)."""

    def __init__(self):
        self.idx = defaultdict(list)
        self.n_cves = 0
        self.n_entries = 0

    def add_cve(self, cve):
        pub = _utc(cve["published"]) if cve.get("published") else None
        self.n_cves += 1
        for conf in cve.get("configurations", []) or []:
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if not m.get("vulnerable"):
                        continue
                    try:
                        part, vendor, product, _ = parse_cpe(m["criteria"])
                    except ValueError:
                        continue
                    self.idx[(part, vendor, product)].append((cve["id"], pub, m))
                    self.n_entries += 1

    def load_feed(self, path):
        op = gzip.open if str(path).endswith(".gz") else open
        with op(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        for v in data.get("vulnerabilities", []):
            self.add_cve(v["cve"])
        return self

    def match(self, cpe, as_of=None, allow_nonversioned=False):
        """Sorted CVE ids affecting `cpe`; `as_of` (datetime) keeps only CVEs published before it."""
        part, vendor, product, ver = parse_cpe(cpe)
        if ver is None and not allow_nonversioned:
            return []
        out = set()
        for cve, pub, m in self.idx.get((part, vendor, product), []):
            if as_of is not None and pub is not None and pub >= as_of:
                continue
            if ver is None or in_range(ver, m):
                out.add(cve)
        return sorted(out)
