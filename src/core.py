"""Validated, dependency-free ranking primitives. Never use future labels as features."""
import csv
import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}\Z")


def read_csv(path):
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def write_csv(path, rows, fields=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = fields or list(rows[0])
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inside(root, relative):
    path = (Path(root) / relative).resolve()
    if not path.is_relative_to(Path(root).resolve()):
        raise ValueError(f"Path escapes project: {relative}")
    return path


def date_value(text):
    value = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def number(value, low, high):
    result = float(value)
    if not math.isfinite(result) or not low <= result <= high:
        raise ValueError(f"Expected finite number in [{low}, {high}], got {value!r}")
    return result


def weights_valid(weights):
    if weights == {"kind": "cvss_times_epss_probability"}:
        return
    keys = {"cvss_weight", "epss_weight", "kev_weight"}
    if set(weights) - keys or not weights:
        raise ValueError("Unexpected or empty score weights")
    if not math.isclose(sum(number(v, 0, 1) for v in weights.values()), 1, abs_tol=1e-9):
        raise ValueError("Weights must sum to one")


def load_config(path=ROOT / "config.json"):
    config = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if date_value(config["cutoff_date"]) >= date_value(config["evaluation_end_date"]):
        raise ValueError("Evaluation end must follow cutoff")
    ranking = config["ranking"]
    for key in ("k_values", "seeds"):
        values = ranking[key]
        if not values or len(values) != len(set(values)) or any(type(v) is not int or v < (1 if key == "k_values" else 0) for v in values):
            raise ValueError(f"Invalid {key}")
    for weights in list(ranking["policies"].values()) + list(config["weight_sensitivity"]["variants"].values()) + list(config.get("additional_policies", {}).values()):
        weights_valid(weights)
    inside(ROOT, config["candidate_dataset"]["file"])
    return config


def validate_records(rows, config):
    cutoff = date_value(config["cutoff_date"] + "T23:59:59.999999Z")
    end = date_value(config["evaluation_end_date"] + "T23:59:59.999999Z")
    seen = set()
    result = []
    for original in rows:
        row = dict(original)
        cve = str(row["cve"]).strip().upper()
        if not CVE_PATTERN.fullmatch(cve) or cve in seen:
            raise ValueError(f"Invalid or duplicate CVE: {cve}")
        seen.add(cve)
        row["cve"] = cve
        for field, high in (("cvss", 10), ("cvss_normalized", 1), ("epss_17_06", 1), ("epss_percentile_17_06", 1)):
            row[field] = number(row[field], 0, high)
        if not math.isclose(row["cvss"] / 10, row["cvss_normalized"], abs_tol=1e-12):
            raise ValueError(f"Inconsistent normalization: {cve}")
        for field in ("future_kev", "kev_before_cutoff", "cvss_modified_after_cutoff"):
            value = number(row[field], 0, 1)
            if value not in (0, 1):
                raise ValueError(f"Nonbinary {field}")
            row[field] = int(value)
        if date_value(row["published"]) > cutoff:
            raise ValueError(f"Published after cutoff: {cve}")
        kev_date = date_value(row["kev_date_added"]) if row.get("kev_date_added") else None
        if row["kev_before_cutoff"] != int(kev_date is not None and kev_date <= cutoff):
            raise ValueError(f"Invalid historical label: {cve}")
        if row["future_kev"] != int(kev_date is not None and cutoff < kev_date <= end):
            raise ValueError(f"Invalid future label: {cve}")
        if row.get("last_modified"):
            flag = int(date_value(row["last_modified"]) > cutoff)
            if flag != row["cvss_modified_after_cutoff"]:
                raise ValueError(f"Invalid modification flag: {cve}")
        result.append(row)
    if not result:
        raise ValueError("Empty candidate dataset")
    return result


def score(row, weights):
    if weights == {"kind": "cvss_times_epss_probability"}:
        return row["cvss_normalized"] * row["epss_17_06"]
    return (weights.get("cvss_weight", 0) * row["cvss_normalized"]
            + weights.get("epss_weight", 0) * row["epss_percentile_17_06"]
            + weights.get("kev_weight", 0) * row["kev_before_cutoff"])


def ranked(rows, weights, seed):
    weights_valid(weights)
    def key(row):
        tie = int(hashlib.sha256(f"{seed}_{row['cve']}".encode()).hexdigest()[:16], 16)
        return (-score(row, weights), -tie, row["cve"])
    return sorted(rows, key=key)


def metrics(labels, k):
    if type(k) is not int or k < 1 or any(x not in (0, 1) for x in labels):
        raise ValueError("Invalid K or nonbinary labels")
    total = sum(labels)
    if total == 0:
        return {"status": "no_positive_labels", "recall_at_k": None, "ndcg_at_k": None, "future_kev_in_top_k": 0, "total_future_kev": 0}
    dcg = sum(value / math.log2(i + 2) for i, value in enumerate(labels[:k]))
    ideal = sum(1 / math.log2(i + 2) for i in range(min(total, k)))
    return {"status": "ok", "recall_at_k": sum(labels[:k]) / total, "ndcg_at_k": dcg / ideal, "future_kev_in_top_k": sum(labels[:k]), "total_future_kev": total}


def workload(labels, target=.5):
    if not 0 < target <= 1 or any(x not in (0, 1) for x in labels):
        raise ValueError("Invalid recall target or labels")
    if not sum(labels):
        return None
    required = math.ceil(sum(labels) * target)
    count = 0
    for i, value in enumerate(labels, 1):
        count += value
        if count >= required:
            return i


def wilson(successes, total):
    """95% Wilson interval; descriptive, assumes independent Bernoulli events."""
    if not 0 <= successes <= total or total < 1:
        raise ValueError("Invalid binomial counts")
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z*z/total
    center = (p + z*z/(2*total)) / denominator
    half = z * math.sqrt(p*(1-p)/total + z*z/(4*total*total)) / denominator
    return max(0, center-half), min(1, center+half)


def mcnemar_exact(b, c):
    """Two-sided exact paired binomial test for discordant CVE hit indicators."""
    n = b + c
    return min(1, 2 * sum(math.comb(n, i) for i in range(min(b, c)+1)) / 2**n) if n else 1.0
