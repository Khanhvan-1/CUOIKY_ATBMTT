"""Rebuild candidates from pinned local raw feeds, retaining an exclusion audit."""
import argparse
import csv
import gzip
import json
from collections import Counter
from pathlib import Path
from core import ROOT, CVE_PATTERN, date_value, inside, load_config, number, validate_records, write_csv, write_json


def choose_cvss(cve):
    # Preserve the project's original preference and first-provider rule.
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        values = cve.get("metrics", {}).get(key, [])
        if values:
            value = values[0].get("cvssData", {}).get("baseScore")
            if value is not None:
                return number(value, 0, 10), version
    raise ValueError("missing_cvss")


def build(config, output, root=ROOT):
    sources = config["sources"]
    cutoff = date_value(config["cutoff_date"] + "T23:59:59.999999Z")
    end = date_value(config["evaluation_end_date"] + "T23:59:59.999999Z")
    epss = {}
    with gzip.open(inside(root, sources["epss"]), "rt", encoding="utf-8-sig") as stream:
        header = stream.readline()
        if "score_date:" + config["cutoff_date"] not in header:
            raise ValueError("EPSS header date differs from cutoff")
        for row in csv.DictReader(line for line in stream if not line.startswith("#")):
            key = row["cve"].strip().upper()
            if key in epss:
                raise ValueError(f"Duplicate EPSS CVE: {key}")
            epss[key] = row
    kev = {}
    with inside(root, sources["kev"]).open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            key = row["cveID"].strip().upper()
            if key in kev:
                raise ValueError(f"Duplicate KEV CVE: {key}")
            date_value(row["dateAdded"])
            kev[key] = row["dateAdded"]
    nvd = {}
    duplicates = 0
    headers = []
    for relative in sources["nvd"]:
        with inside(root, relative).open(encoding="utf-8") as stream:
            document = json.load(stream)
        headers.append({"file": relative, **{k: document.get(k) for k in ("timestamp", "version", "totalResults")}})
        for item in document["vulnerabilities"]:
            cve = item["cve"]
            key = cve["id"].strip().upper()
            if not CVE_PATTERN.fullmatch(key):
                raise ValueError(f"Invalid NVD CVE: {key}")
            try:
                cvss, version = choose_cvss(cve)
            except (ValueError, TypeError):
                cvss, version = None, ""
            record = {"cve": key, "published": cve.get("published", ""), "last_modified": cve.get("lastModified", ""), "cvss": cvss, "cvss_version": version, "vuln_status": cve.get("vulnStatus", "")}
            if key in nvd:
                duplicates += 1
                if date_value(record["last_modified"]) <= date_value(nvd[key]["last_modified"]):
                    continue
            nvd[key] = record
        del document
    candidates, excluded = [], []
    for key, row in sorted(nvd.items()):
        try:
            published = date_value(row["published"])
            modified = date_value(row["last_modified"])
            if published > cutoff:
                raise ValueError("published_after_cutoff")
            if row["vuln_status"].lower() == "rejected":
                raise ValueError("rejected_cve")
            if row["cvss"] is None:
                raise ValueError("missing_or_invalid_cvss")
            if key not in epss:
                raise ValueError("missing_epss")
            probability = number(epss[key]["epss"], 0, 1)
            percentile = number(epss[key]["percentile"], 0, 1)
            added = date_value(kev[key]) if key in kev else None
            candidates.append({"cve": key, "published": row["published"], "last_modified": row["last_modified"], "cvss": row["cvss"], "cvss_normalized": row["cvss"]/10, "cvss_version": row["cvss_version"], "epss_17_06": probability, "epss_percentile_17_06": percentile, "kev_before_cutoff": int(added is not None and added <= cutoff), "future_kev": int(added is not None and cutoff < added <= end), "kev_date_added": kev.get(key, ""), "cvss_modified_after_cutoff": int(modified > cutoff)})
        except (ValueError, TypeError, KeyError) as error:
            excluded.append({"cve": key, "reason": str(error)})
    candidates = validate_records(candidates, config)
    output = Path(output)
    write_csv(output / "candidates.csv", candidates)
    write_csv(output / "excluded.csv", excluded, ["cve", "reason"])
    audit = {"raw_unique_nvd": len(nvd), "duplicate_nvd": duplicates, "candidate_count": len(candidates), "future_kev_count": sum(r["future_kev"] for r in candidates), "historical_kev_count": sum(r["kev_before_cutoff"] for r in candidates), "modified_after_cutoff": sum(r["cvss_modified_after_cutoff"] for r in candidates), "future_modified": sum(r["future_kev"] * r["cvss_modified_after_cutoff"] for r in candidates), "excluded_count": len(excluded), "exclusion_reasons": dict(Counter(r["reason"] for r in excluded)), "cvss_versions": dict(Counter(r["cvss_version"] for r in candidates)), "nvd_metadata": headers, "epss_metadata": header.strip(), "download_date": "Not recorded in original project; feed timestamps are not download dates."}
    write_json(output / "data_audit.json", audit)
    return candidates, audit


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--output", type=Path, default=ROOT / "experiments" / "prepared")
    args = parser.parse_args()
    _, audit = build(load_config(args.config), args.output)
    print(json.dumps(audit, ensure_ascii=False, indent=2))
