"""CVSS vector normalisation and base-score formulas (v2, v3.0, v3.1).

CVSS v4.0 scores are NOT computed here (the official macro-vector table is
large); they are looked up from vector->score pairs published in NVD feeds.
"""
import math
import re

VERSIONS = ("4.0", "3.1", "3.0", "2.0")
HISTORY_TYPE_TO_VERSION = {"CVSS V4.0": "4.0", "CVSS V3.1": "3.1", "CVSS V3": "3.0",
                           "CVSS V3.0": "3.0", "CVSS V2": "2.0"}
_PREFIX = re.compile(r"^.*?(?=\(?AV:|CVSS:)", re.S)


def normalize_vector(text):
    """Canonical vector: no source prefix, no 'CVSS:x.y/', no parentheses, no ':X' parts."""
    if not text:
        return ""
    v = _PREFIX.sub("", str(text).strip(), count=1).strip().strip("()")
    v = re.sub(r"^CVSS:\d\.\d/", "", v)
    parts = [p for p in v.split("/") if p and not p.endswith(":X")]
    return "/".join(parts)


def _parse(vector):
    out = {}
    for p in vector.split("/"):
        if ":" in p:
            k, val = p.split(":", 1)
            out[k] = val
    return out


def _roundup31(x):
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def _roundup30(x):
    return math.ceil(x * 10 - 1e-9) / 10.0


def score_v3(vector, version="3.1"):
    m = _parse(vector)
    try:
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        changed = {"U": False, "C": True}[m["S"]]
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0.0}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    rnd = _roundup31 if version == "3.1" else _roundup30
    return rnd(min(1.08 * (impact + expl), 10)) if changed else rnd(min(impact + expl, 10))


def score_v2(vector):
    m = _parse(vector)
    try:
        av = {"L": .395, "A": .646, "N": 1.0}[m["AV"]]
        ac = {"H": .35, "M": .61, "L": .71}[m["AC"]]
        au = {"M": .45, "S": .56, "N": .704}[m["Au"]]
        c, i, a = ({"N": 0.0, "P": .275, "C": .660}[m[k]] for k in ("C", "I", "A"))
    except KeyError:
        return None
    impact = 10.41 * (1 - (1 - c) * (1 - i) * (1 - a))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round(((0.6 * impact) + (0.4 * expl) - 1.5) * f + 1e-9, 1)


def base_score(version, vector, lookup=None):
    """Score for a normalised vector. lookup: {(version, vector): score} from NVD feeds."""
    if lookup is not None and (version, vector) in lookup:
        return lookup[(version, vector)]
    if version in ("3.1", "3.0"):
        return score_v3(vector, version)
    if version == "2.0":
        return score_v2(vector)
    return None  # v4.0 without a published example


V3_FEATURES = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C"}


def vector_flags(vector):
    """Binary exploitability flags from a v3/v4 vector (network, low complexity, no priv, no UI)."""
    m = _parse(vector or "")
    return {"av_network": int(m.get("AV") == "N"), "ac_low": int(m.get("AC") == "L"),
            "pr_none": int(m.get("PR") == "N" or m.get("Au") == "N"),
            "ui_none": int(m.get("UI") == "N")}
