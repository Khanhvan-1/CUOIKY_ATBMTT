"""Substitute for Harry et al. (2025) Fig. 21: risk = mean CVSS x mean EPSS per
vendor (and per vendor:product) from CPE, instead of per county (no county data)."""
import json
import os

import numpy as np
import pandas as pd


def aggregate(rows, key):
    """rows: DataFrame with columns cve, cvss, epss, and `key` (one row per CVE x unit)."""
    g = rows.groupby(key).agg(n_cve=("cve", "nunique"), mean_cvss=("cvss", "mean"), mean_epss=("epss", "mean"))
    g["risk"] = g["mean_cvss"] * g["mean_epss"]
    return g.reset_index()


def explode_units(d):
    d = d.loc[(d["vendor_products"] != "") & d["cvss"].notna()]
    vp = d.assign(vendor_product=d["vendor_products"].str.split(";")).explode("vendor_product")
    vp["vendor"] = vp["vendor_product"].str.split(":").str[0]
    return vp


def run(df, cutoff, cfg, out_dir):
    d = df.loc[(df["panel"] == "pit") & (df["cutoff"] == cutoff)]
    vp = explode_units(d)
    paper = cfg["paper_fig21"]
    rows, tables = [], {}
    for unit in ("vendor", "vendor_product"):
        per = vp.drop_duplicates(["cve", unit])
        agg = aggregate(per, unit)
        tables[unit] = agg
        for min_n in (1, 5):
            a = agg.loc[agg["n_cve"] >= min_n, "risk"]
            rows.append({"unit": unit, "min_cves_per_unit": min_n, "units": int(len(a)),
                         "cves": int(per.loc[per[unit].isin(agg.loc[agg.n_cve >= min_n, unit]), "cve"].nunique()),
                         "mean_risk": float(a.mean()), "median_risk": float(a.median()),
                         "p90_risk": float(np.quantile(a, .9)), "max_risk": float(a.max()),
                         "paper_mean": paper["mean"], "paper_median": paper["median"],
                         "paper_units": paper["units"], "paper_unit": paper["unit_name"]})
    summary = pd.DataFrame(rows)
    summary.to_csv(os.path.join(out_dir, "vendor_risk_summary.csv"), index=False)
    tables["vendor"].sort_values("risk", ascending=False).to_csv(os.path.join(out_dir, "vendor_risk.csv"), index=False)
    tables["vendor_product"].sort_values("risk", ascending=False).to_csv(
        os.path.join(out_dir, "vendor_product_risk.csv"), index=False)
    with open(os.path.join(out_dir, "vendor_risk_note.json"), "w", encoding="utf-8") as f:
        json.dump({"cutoff": cutoff, "cvss": "point-in-time CVSS at cutoff", "epss": f"EPSS of {cutoff}",
                   "unit": "CPE vendor (and vendor:product) of vulnerable configurations, from the 2026-09 NVD snapshot",
                   "statement": "Substitute for the paper's county-level Figure 21; not a replication: units, "
                                "CVE population and dates differ."}, f, indent=2)
    return summary, tables
