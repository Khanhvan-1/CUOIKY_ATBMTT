"""Build the point-in-time panel DT137-PIT-2025-2026.

The CVE state at each cutoff T is obtained by replaying the NVD CVE Change
History *forward* from each CVE's 'New CVE Received' event, stopping at T.
Nothing dated at or after T can enter a feature row (see tests/test_final.py).
"""
import csv
import glob
import gzip
import json
import math
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from cvss_calc import HISTORY_TYPE_TO_VERSION, VERSIONS, base_score, normalize_vector, vector_flags

NVD_SOURCE = "nvd@nist.gov"
SSVC_EXPL = {"none": 0, "poc": 1, "public poc": 1, "active": 2}


def utc(text):
    """Parse NVD/KEV/EPSS date strings to aware UTC datetimes."""
    t = str(text).strip().replace("Z", "+00:00")
    if " +0000" in t:
        t = t.replace(" +0000", "+00:00")
    d = datetime.fromisoformat(t)
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def month_cutoffs(first, last):
    out, d = [], utc(first)
    end = utc(last)
    while d <= end:
        out.append(d)
        d = d.replace(year=d.year + (d.month // 12), month=d.month % 12 + 1)
    return out


# ----------------------------------------------------------------- side data
def load_kev(path):
    kev = {}
    with open(path, encoding="utf-8-sig", newline="") as f:
        for r in csv.DictReader(f):
            kev[r["cveID"].strip().upper()] = (utc(r["dateAdded"]), r.get("vendorProject", ""),
                                               r.get("product", ""))
    return kev


def load_exploitdb(path):
    """cve -> sorted list of availability dates = max(date_published, date_added)."""
    out = defaultdict(list)
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            dates = [r.get("date_published"), r.get("date_added")]
            dates = [utc(x) for x in dates if x]
            if not dates:
                continue
            avail = max(dates)
            for code in re.findall(r"CVE-\d{4}-\d{4,}", r.get("codes", "") or "", re.I):
                out[code.upper()].append(avail)
    return {k: sorted(v) for k, v in out.items()}


def load_metasploit(path):
    """cve -> sorted module mod_time list. mod_time >= creation time, so
    'mod_time < T' proves the module existed before T (conservative, lossy)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    out = defaultdict(list)
    for mod in data.values():
        mt = mod.get("mod_time")
        if not mt:
            continue
        t = utc(mt)
        for ref in mod.get("references") or []:
            if re.fullmatch(r"CVE-\d{4}-\d{4,}", ref or "", re.I):
                out[ref.upper()].append(t)
    return {k: sorted(v) for k, v in out.items()}


def count_before(dates, t):
    n = 0
    for d in dates:
        if d < t:
            n += 1
        else:
            break
    return n


def load_epss(epss_dir, day):
    path = os.path.join(epss_dir, f"epss_scores-{day:%Y-%m-%d}.csv.gz")
    out = {}
    with gzip.open(path, "rt", encoding="utf-8") as f:
        header = f.readline()
        if f"score_date:{day:%Y-%m-%d}" not in header:
            raise ValueError(f"EPSS header date mismatch in {path}: {header.strip()}")
        for r in csv.DictReader(line for line in f if not line.startswith("#")):
            out[r["cve"].strip().upper()] = (float(r["epss"]), float(r["percentile"]))
    return out, header.strip()


# --------------------------------------------------------- NVD snapshot data
def iter_nvd(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as f:
        doc = json.load(f)
    meta = {k: doc.get(k) for k in ("timestamp", "totalResults")}
    vulns = doc.pop("vulnerabilities")
    del doc
    return meta, vulns


def snapshot_metrics(cve):
    """{(version, source): (vector, score)} from an NVD JSON record."""
    out = {}
    keymap = {"cvssMetricV40": "4.0", "cvssMetricV31": "3.1", "cvssMetricV30": "3.0", "cvssMetricV2": "2.0"}
    for key, ver in keymap.items():
        for m in cve.get("metrics", {}).get(key, []):
            d = m.get("cvssData", {})
            vec = normalize_vector(d.get("vectorString", ""))
            if vec and d.get("baseScore") is not None:
                out.setdefault((ver, m.get("source", "")), (vec, float(d["baseScore"])))
    return out


def select_cvss(metrics):
    """Same rule for snapshot and replay: highest version (4.0>3.1>3.0>2.0); within
    a version the NVD's own vector, else the alphabetically first source.
    metrics: {(version, source): vector}. Returns (version, source, vector) or None."""
    for ver in VERSIONS:
        srcs = sorted(s for (v, s) in metrics if v == ver)
        if srcs:
            src = NVD_SOURCE if NVD_SOURCE in srcs else srcs[0]
            return ver, src, metrics[(ver, src)]
    return None


def cpe_vendor_products(cve):
    out = set()
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    p = m.get("criteria", "").split(":")
                    if len(p) > 5:
                        out.add(f"{p[3]}:{p[4]}")
    return sorted(out)


def build_snapshot_tables(root, cfg, log=print):
    """Score lookup from all feeds + per-CVE snapshot info from the 2025/2026 feeds."""
    lookup, conflicts = {}, 0
    snap, metas, legacy = {}, [], {}
    feeds = cfg["sources"]["nvd_lookup_feeds"] + cfg["sources"]["nvd_snapshots"]
    for rel in feeds:
        meta, vulns = iter_nvd(os.path.join(root, rel))
        metas.append({"file": rel, **meta})
        is_snapshot = rel in cfg["sources"]["nvd_snapshots"]
        for item in vulns:
            cve = item["cve"]
            ms = snapshot_metrics(cve)
            for (ver, _src), (vec, score) in ms.items():
                if (ver, vec) in lookup and lookup[(ver, vec)] != score:
                    conflicts += 1
                lookup.setdefault((ver, vec), score)
            if is_snapshot:
                sel = select_cvss({k: v[0] for k, v in ms.items()})
                snap[cve["id"].upper()] = {
                    "snap_cvss": ms[(sel[0], sel[1])][1] if sel else None,
                    "snap_version": sel[0] if sel else "",
                    "snap_vector": sel[2] if sel else "",
                    "published": cve.get("published", ""),
                    "last_modified": cve.get("lastModified", ""),
                    "status": cve.get("vulnStatus", ""),
                    "vendor_products": ";".join(cpe_vendor_products(cve)),
                }
            elif cve.get("published", "") < "2025-01-01":
                sel = select_cvss({k: v[0] for k, v in ms.items()})
                legacy[cve["id"].upper()] = {
                    "published": cve.get("published", ""), "status": cve.get("vulnStatus", ""),
                    "snap_cvss": ms[(sel[0], sel[1])][1] if sel else None,
                    "snap_vector": sel[2] if sel else "", "snap_version": sel[0] if sel else ""}
        del vulns
        log(f"  snapshot feed {rel}: lookup size {len(lookup)}")
    return lookup, snap, legacy, {"feeds": metas, "lookup_pairs": len(lookup), "lookup_conflicts": conflicts}


# ------------------------------------------------------------ history replay
def history_files(hist_dir):
    files = sorted(glob.glob(os.path.join(hist_dir, "history_*.json")))
    windows = defaultdict(list)
    for f in files:
        m = re.search(r"history_(\d{8})_(\d{8})_(\d{7})\.json$", f)
        windows[(m.group(1), m.group(2))].append((int(m.group(3)), f))
    return windows


def history_coverage(hist_dir):
    """Return (ordered file list, complete_until datetime, audit dict).
    Windows are contiguous; data counts as complete up to the last event of the
    first incomplete window (events inside a window are ordered by 'created')."""
    windows = history_files(hist_dir)
    ordered, audit = [], []
    complete_until = None
    for key in sorted(windows):
        pages = sorted(windows[key])
        with open(pages[-1][1], encoding="utf-8") as f:
            last = json.load(f)
        total = last["totalResults"]
        expected = math.ceil(total / 5000) if total else 1
        contiguous = [p for i, p in enumerate(pages) if p[0] == i * 5000]
        full = len(contiguous) == expected
        ordered += [p[1] for p in contiguous]
        audit.append({"window": f"{key[0]}-{key[1]}", "total_events": total, "pages": len(contiguous),
                      "expected_pages": expected, "complete": full})
        if full:
            complete_until = utc(key[1][:4] + "-" + key[1][4:6] + "-" + key[1][6:] + "T23:59:59.999")
        else:
            with open(contiguous[-1][1], encoding="utf-8") as f:
                evs = json.load(f)["cveChanges"]
            complete_until = utc(evs[-1]["change"]["created"]) if evs else complete_until
            break
    return ordered, complete_until, audit


class CveState:
    __slots__ = ("received", "rejected", "vectors", "n_refs", "exploit_urls", "ssvc", "analyzed")

    def __init__(self, received):
        self.received = received
        self.rejected = False
        self.vectors = {}          # (version, source) -> normalised vector
        self.n_refs = 0
        self.exploit_urls = set()
        self.ssvc = None           # (exploitation, automatable, technicalImpact)
        self.analyzed = False


def _ref_url(text):
    m = re.search(r"(https?://\S+)", text or "")
    return m.group(1) if m else ""


def apply_change(states, ch, stats):
    cve = ch["cveId"].upper()
    name = ch.get("eventName", "")
    created = utc(ch["created"])
    src = ch.get("sourceIdentifier", "")
    st = states.get(cve)
    if name == "New CVE Received":
        if st is None:
            st = states[cve] = CveState(created)
        else:
            stats["duplicate_new"] += 1
    if st is None:
        stats["events_outside_universe"] += 1
        return
    if name == "CVE Rejected":
        st.rejected = True
    elif "Unreject" in name:
        st.rejected = False
    elif name in ("Initial Analysis", "Reanalysis", "Modified Analysis"):
        st.analyzed = True
    for d in ch.get("details") or []:
        typ, act = d.get("type", ""), d.get("action", "")
        if typ in HISTORY_TYPE_TO_VERSION:
            ver = HISTORY_TYPE_TO_VERSION[typ]
            if act in ("Removed", "Changed"):
                old = normalize_vector(d.get("oldValue"))
                key = (ver, src)
                if st.vectors.get(key) == old:
                    del st.vectors[key]
                else:
                    hit = [k for k, v in st.vectors.items() if k[0] == ver and v == old]
                    if hit:
                        del st.vectors[hit[0]]
                    else:
                        stats["cvss_remove_unmatched"] += 1
            if act in ("Added", "Changed"):
                st.vectors[(ver, src)] = normalize_vector(d.get("newValue"))
        elif typ == "Reference":
            st.n_refs += 1 if act == "Added" else (-1 if act == "Removed" else 0)
        elif typ == "Reference Type":
            if act in ("Removed", "Changed") and "Exploit" in str(d.get("oldValue", "")):
                st.exploit_urls.discard(_ref_url(d.get("oldValue")))
            if act in ("Added", "Changed") and "Exploit" in str(d.get("newValue", "")):
                st.exploit_urls.add(_ref_url(d.get("newValue")))
        elif typ == "SSVC" and act in ("Added", "Changed"):
            val = d.get("newValue")
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except ValueError:
                    val = None
            if isinstance(val, dict):
                opts = {}
                for o in val.get("options", []):
                    opts.update({k.lower(): str(v).lower() for k, v in o.items()})
                st.ssvc = (SSVC_EXPL.get(opts.get("exploitation"), 0),
                           int(opts.get("automatable") == "yes"),
                           int(opts.get("technicalimpact") == "total"))
    st.n_refs = max(st.n_refs, 0)
    stats["events_applied"] += 1


def replay(files, cutoffs, on_cutoff, log=print):
    """Stream history files in order; call on_cutoff(T, states) just before the
    first event with created >= T. Returns final states and stats."""
    states, stats = {}, Counter()
    pending = list(cutoffs)
    last_time = None
    for i, path in enumerate(files):
        with open(path, encoding="utf-8") as f:
            changes = json.load(f)["cveChanges"]
        for c in changes:
            ch = c["change"]
            t = utc(ch["created"])
            if last_time is not None and t < last_time - timedelta(seconds=1):
                stats["out_of_order_events"] += 1
            last_time = t if last_time is None else max(last_time, t)
            while pending and t >= pending[0]:
                on_cutoff(pending.pop(0), states)
            apply_change(states, ch, stats)
        del changes
        if i % 40 == 0:
            log(f"  replay {i+1}/{len(files)} files, {len(states)} CVEs, last {last_time}")
    return states, stats, pending


def state_cvss(st, lookup, stats=None):
    """Selected (version, score, vector, source) at the moment, falling back to a lower
    version when a v4.0 vector has no published score."""
    vectors = dict(st.vectors)
    while vectors:
        sel = select_cvss(vectors)
        score = base_score(sel[0], sel[2], lookup)
        if score is not None:
            return sel[0], score, sel[2], sel[1]
        if stats is not None:
            stats["cvss_unscorable_vector"] += 1
        for k in [k for k in vectors if k[0] == sel[0]]:
            del vectors[k]
    return "", None, "", ""


FIELDS = ["panel", "cve", "cutoff", "received", "age_days", "cvss", "has_cvss", "cvss_version", "cvss_v4",
          "cvss_nvd_source", "av_network", "ac_low", "pr_none", "ui_none", "snap_cvss", "cvss_differs_snapshot",
          "epss", "epss_pct", "epss_prev", "epss_delta", "nvd_analyzed", "n_refs", "exploit_ref",
          "has_ssvc", "ssvc_exploitation", "ssvc_automatable", "ssvc_total", "edb_before", "msf_before",
          "kev_before", "kev_date", "label_90", "label_180", "vendor_products"]


def build_panel(root, cfg, out_dir, log=print):
    """Main builder. Writes panel.csv.gz, cutoff_counts.csv, data_audit.json."""
    src = cfg["sources"]
    os.makedirs(out_dir, exist_ok=True)
    log("Loading KEV / Exploit-DB / Metasploit ...")
    kev = load_kev(os.path.join(root, src["kev"]))
    edb = load_exploitdb(os.path.join(root, src["exploitdb"]))
    msf = load_metasploit(os.path.join(root, src["metasploit"]))
    kev_last = max(v[0] for v in kev.values())
    log("Building NVD score lookup and snapshot table ...")
    lookup, snap, legacy, snap_audit = build_snapshot_tables(root, cfg, log)
    files, complete_until, hist_audit = history_coverage(os.path.join(root, src["nvd_history_dir"]))
    wanted = month_cutoffs(cfg["cutoffs"]["first"], cfg["cutoffs"]["last"])
    cutoffs = [c for c in wanted if c <= complete_until]
    dropped = [c.date().isoformat() for c in wanted if c > complete_until]
    # extra cutoff reproducing the midterm dataset (end of 2026-06-17, EPSS of 2026-06-17)
    mid = cfg.get("midterm_cutoff")
    special = {}
    if mid:
        t_mid = utc(mid["instant"])
        special[t_mid] = (os.path.join(root, mid["epss_dir"]), utc(mid["epss_date"]), "midterm")
        cutoffs = sorted(set(cutoffs) | {t_mid})
    log(f"History complete until {complete_until}; cutoffs used {len(cutoffs)}; dropped {dropped}")
    w90, w180 = cfg["label_windows_days"]["primary"], cfg["label_windows_days"]["sensitivity"]
    epss_dir = os.path.join(root, src["epss_dir"])
    counts, epss_headers = [], {}
    out_path = os.path.join(out_dir, "panel.csv.gz")
    fh = gzip.open(out_path, "wt", encoding="utf-8", newline="")
    writer = csv.DictWriter(fh, fieldnames=FIELDS)
    writer.writeheader()
    cvss_stats = Counter()

    def on_cutoff(T, states):
        e_dir, e_day, panel = special.get(T, (epss_dir, T, "pit"))
        epss, header = load_epss(e_dir, e_day)
        prev_day = (e_day - timedelta(days=1)).replace(day=1)
        try:
            epss_prev, _ = load_epss(epss_dir, prev_day)
        except FileNotFoundError:
            epss_prev = {}
        epss_headers[f"{panel}:{T.date().isoformat()}"] = header
        full90 = T + timedelta(days=w90) <= kev_last + timedelta(days=1)
        full180 = T + timedelta(days=w180) <= kev_last + timedelta(days=1)
        c = Counter()
        for cve, st in states.items():
            if st.received >= T:
                continue
            c["received_before_cutoff"] += 1
            if st.rejected:
                c["excluded_rejected"] += 1
                continue
            if cve not in epss:
                c["excluded_missing_epss"] += 1
                continue
            ver, score, vec, csrc = state_cvss(st, lookup, cvss_stats)
            p, pct = epss[cve]
            pp = epss_prev.get(cve, (p, pct))[0]
            kd = kev[cve][0] if cve in kev else None
            kev_before = int(kd is not None and kd < T)
            lab90 = int(kd is not None and T <= kd < T + timedelta(days=w90)) if full90 else ""
            lab180 = int(kd is not None and T <= kd < T + timedelta(days=w180)) if full180 else ""
            sn = snap.get(cve, {})
            snap_cvss = sn.get("snap_cvss")
            flags = vector_flags(vec)
            ssvc = st.ssvc
            row = {
                "panel": panel, "cve": cve, "cutoff": T.date().isoformat(), "received": st.received.isoformat(),
                "age_days": round((T - st.received).total_seconds() / 86400, 3),
                "cvss": "" if score is None else score, "has_cvss": int(score is not None),
                "cvss_version": ver, "cvss_v4": int(ver == "4.0"), "cvss_nvd_source": int(csrc == NVD_SOURCE),
                **flags,
                "snap_cvss": "" if snap_cvss is None else snap_cvss,
                "cvss_differs_snapshot": int((score if score is not None else -1) != (snap_cvss if snap_cvss is not None else -1)),
                "epss": p, "epss_pct": pct, "epss_prev": pp, "epss_delta": round(p - pp, 6),
                "nvd_analyzed": int(st.analyzed), "n_refs": st.n_refs, "exploit_ref": int(bool(st.exploit_urls)),
                "has_ssvc": int(ssvc is not None), "ssvc_exploitation": ssvc[0] if ssvc else 0,
                "ssvc_automatable": ssvc[1] if ssvc else 0, "ssvc_total": ssvc[2] if ssvc else 0,
                "edb_before": count_before(edb.get(cve, []), T), "msf_before": count_before(msf.get(cve, []), T),
                "kev_before": kev_before, "kev_date": kd.date().isoformat() if kd else "",
                "label_90": lab90, "label_180": lab180, "vendor_products": sn.get("vendor_products", ""),
            }
            writer.writerow(row)
            c["rows"] += 1
            c["kev_before"] += kev_before
            c["has_cvss"] += int(score is not None)
            c["cvss_differs_snapshot"] += row["cvss_differs_snapshot"]
            c["in_snapshot"] += int(bool(sn))
            c["exploit_evidence"] += int(row["edb_before"] > 0 or row["msf_before"] > 0 or row["exploit_ref"])
            if not kev_before:
                c["main_cohort"] += 1
                c["pos_90"] += int(lab90 == 1)
                c["pos_180"] += int(lab180 == 1)
        counts.append({"panel": panel, "cutoff": T.date().isoformat(), "label90_complete": int(full90),
                       "label180_complete": int(full180), **c})
        log(f"  cutoff {T.date()}: rows {c['rows']}, main {c['main_cohort']}, pos90 {c['pos_90']}")

    states, stats, never = replay(files, cutoffs, on_cutoff, log)
    for T in never:  # cutoffs exactly at the end of complete history
        on_cutoff(T, states)

    # legacy benchmark panel: CVEs published before 2025 (2023/2024 feeds) at the test cutoffs.
    # Their CVSS comes from the 2026-12 feed snapshot (NOT point-in-time) -> documented leakage.
    t0, t1 = utc(cfg["split"]["test"][0]), utc(cfg["split"]["test"][1])
    for T in [c for c in cutoffs if t0 <= c <= t1 and c not in special]:
        epss, _ = load_epss(epss_dir, T)
        epss_prev, _ = load_epss(epss_dir, (T - timedelta(days=1)).replace(day=1))
        full90 = T + timedelta(days=w90) <= kev_last + timedelta(days=1)
        c = Counter()
        for cve, info in legacy.items():
            if info["status"].lower() == "rejected" or cve not in epss:
                c["excluded"] += 1
                continue
            kd = kev[cve][0] if cve in kev else None
            p, pct = epss[cve]
            pp = epss_prev.get(cve, (p, pct))[0]
            score = info["snap_cvss"]
            row = {k: 0 for k in FIELDS}
            row.update({
                "panel": "legacy", "cve": cve, "cutoff": T.date().isoformat(), "received": info["published"],
                "age_days": round((T - utc(info["published"])).total_seconds() / 86400, 3),
                "cvss": "" if score is None else score, "has_cvss": int(score is not None),
                "cvss_version": info["snap_version"], "cvss_v4": int(info["snap_version"] == "4.0"),
                **vector_flags(info["snap_vector"]), "snap_cvss": "" if score is None else score,
                "epss": p, "epss_pct": pct, "epss_prev": pp, "epss_delta": round(p - pp, 6),
                "edb_before": count_before(edb.get(cve, []), T), "msf_before": count_before(msf.get(cve, []), T),
                "kev_before": int(kd is not None and kd < T), "kev_date": kd.date().isoformat() if kd else "",
                "label_90": int(kd is not None and T <= kd < T + timedelta(days=w90)) if full90 else "",
                "label_180": "", "vendor_products": ""})
            writer.writerow(row)
            c["rows"] += 1
            if not row["kev_before"]:
                c["main_cohort"] += 1
                c["pos_90"] += int(row["label_90"] == 1)
        counts.append({"panel": "legacy", "cutoff": T.date().isoformat(), "label90_complete": int(full90), **c})
        log(f"  legacy cutoff {T.date()}: rows {c['rows']}, pos90 {c['pos_90']}")
    fh.close()

    # validation of the replay against the 2026-09 snapshot for records untouched since history end
    agree = Counter()
    for cve, st in states.items():
        sn = snap.get(cve)
        if not sn or not sn["last_modified"] or utc(sn["last_modified"]) > complete_until:
            continue
        ver, score, vec, _ = state_cvss(st, lookup)
        agree["compared"] += 1
        agree["same_score"] += int((score if score is not None else -1) == (sn["snap_cvss"] if sn["snap_cvss"] is not None else -1))
        agree["same_vector"] += int(vec == sn["snap_vector"])
    with open(os.path.join(out_dir, "cutoff_counts.csv"), "w", encoding="utf-8", newline="") as f:
        keys = sorted({k for r in counts for k in r}, key=lambda k: (k not in ("panel", "cutoff"), k != "panel", k))
        w = csv.DictWriter(f, fieldnames=keys, restval=0)
        w.writeheader()
        w.writerows(counts)
    audit = {
        "dataset_name": cfg["dataset_name"],
        "history_windows": hist_audit,
        "history_files_used": len(files),
        "history_complete_until": complete_until.isoformat(),
        "cutoffs_used": [c.isoformat() for c in cutoffs],
        "legacy_universe": len(legacy),
        "cutoffs_dropped_incomplete_history": dropped,
        "replay_stats": dict(stats),
        "cvss_scoring_stats": dict(cvss_stats),
        "universe_size_final": len(states),
        "replay_vs_snapshot_validation": dict(agree),
        "snapshot": snap_audit,
        "kev_entries": len(kev), "kev_last_date_added": kev_last.date().isoformat(),
        "exploitdb_cves": len(edb), "metasploit_cves": len(msf),
        "epss_headers": epss_headers,
        "per_cutoff": counts,
    }
    with open(os.path.join(out_dir, "data_audit.json"), "w", encoding="utf-8") as f:
        json.dump(audit, f, ensure_ascii=False, indent=2, default=str)
    return out_path, audit
