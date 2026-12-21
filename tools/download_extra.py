#!/usr/bin/env python3
"""Reproducible download of extra public datasets for DT137 (stdlib only).

Writes ONLY under data/extra/ (relative to the project root). Existing files
are skipped, so the script can be re-run to resume.

Usage (from anywhere):
    python -I tools/download_extra.py                       # everything
    python -I tools/download_extra.py --steps epss,nvd       # some steps
    python -I tools/download_extra.py --steps history --history-budget-min 60
    python -I tools/download_extra.py --steps manifest

Steps: epss, nvd, history, kev, exploitdb, metasploit, manifest
"""
import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXTRA = os.path.join(ROOT, "data", "extra")
LOG = os.path.join(EXTRA, "download_log.json")
UA = "DT137-research-downloader/1.0 (python-urllib)"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

EPSS_URLS = ["https://epss.empiricalsecurity.com/epss_scores-{d}.csv.gz",
             "https://epss.cyentia.com/epss_scores-{d}.csv.gz"]
NVD_FEED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz"
HISTORY_API = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
KEV_GIT = "https://github.com/cisagov/kev-data"
KEV_CSV = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
EXPLOITDB = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
METASPLOIT = ("https://raw.githubusercontent.com/rapid7/metasploit-framework/"
              "master/db/modules_metadata_base.json")


def now_utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_log():
    if os.path.exists(LOG):
        with open(LOG, encoding="utf-8") as f:
            return json.load(f)
    return {"files": {}, "events": []}


def save_log(log):
    os.makedirs(EXTRA, exist_ok=True)
    tmp = LOG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(log, f, indent=1)
    os.replace(tmp, LOG)


def event(log, step, status, msg):
    line = {"time": now_utc(), "step": step, "status": status, "msg": msg}
    log["events"].append(line)
    print(f"[{line['time']}] {step}: {status} {msg}", flush=True)
    save_log(log)


def rel(path):
    return os.path.relpath(path, EXTRA).replace("\\", "/")


def fetch(url, dest, retries=4, timeout=300):
    """Download url to dest atomically. Returns HTTP status (raises on failure)."""
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r, \
                    open(dest + ".part", "wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
                status = r.status
            os.replace(dest + ".part", dest)
            return status
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (403, 404, 410):
                break
        except Exception as e:  # network errors
            last = e
        time.sleep(5 * (2 ** attempt))
    if os.path.exists(dest + ".part"):
        os.remove(dest + ".part")
    raise last


def record(log, path, url, snapshot):
    log["files"][rel(path)] = {"source_url": url, "date_utc": snapshot,
                               "downloaded_utc": now_utc()}
    save_log(log)


# ---------------------------------------------------------------- steps
def step_epss(log):
    out = os.path.join(EXTRA, "epss")
    days = []
    for y in (2025, 2026):
        for m in range(1, 13):
            d = dt.date(y, m, 1)
            if dt.date(2025, 1, 1) <= d <= dt.date(2026, 11, 1):
                days.append(d.isoformat())
    for d in days:
        dest = os.path.join(out, f"epss_scores-{d}.csv.gz")
        if os.path.exists(dest):
            continue
        for tmpl in EPSS_URLS:
            url = tmpl.format(d=d)
            try:
                fetch(url, dest)
                with gzip.open(dest, "rb") as g:  # integrity check
                    g.read(256)
                record(log, dest, url, d)
                event(log, "epss", "ok", d + " <- " + url)
                break
            except Exception as e:
                event(log, "epss", "fail", f"{d} {url}: {e}")
        time.sleep(1)


def step_nvd(log):
    out = os.path.join(EXTRA, "nvd")
    for y in (2023, 2024):
        url = NVD_FEED.format(y=y)
        dest = os.path.join(out, os.path.basename(url))
        if os.path.exists(dest):
            continue
        try:
            fetch(url, dest, timeout=900)
            record(log, dest, url, now_utc())
            event(log, "nvd", "ok", url)
        except Exception as e:
            event(log, "nvd", "fail", f"{url}: {e}")
        time.sleep(6.5)


def history_windows(start, end, days=119):
    s = start
    while s <= end:
        e = min(s + dt.timedelta(days=days) - dt.timedelta(milliseconds=1), end)
        yield s, e
        s = e + dt.timedelta(milliseconds=1)


def iso_ms(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}"


def step_history(log, budget_min, per_page=5000, sleep_s=6.5):
    out = os.path.join(EXTRA, "nvd_history")
    os.makedirs(out, exist_ok=True)
    t0 = time.monotonic()
    start = dt.datetime(2025, 1, 1)
    end = dt.datetime(2026, 11, 30, 23, 59, 59, 999000)
    requests_made = 0
    for ws, we in history_windows(start, end):
        idx, total = 0, None
        while total is None or idx < total:
            name = f"history_{ws:%Y%m%d}_{we:%Y%m%d}_{idx:07d}.json"
            dest = os.path.join(out, name)
            if os.path.exists(dest):
                with open(dest, encoding="utf-8") as f:
                    total = json.load(f).get("totalResults", 0)
                idx += per_page
                continue
            if (time.monotonic() - t0) / 60 > budget_min:
                event(log, "history", "stopped",
                      f"time budget {budget_min} min reached before {name}")
                return
            q = urllib.parse.urlencode({
                "changeStartDate": iso_ms(ws), "changeEndDate": iso_ms(we),
                "resultsPerPage": per_page, "startIndex": idx})
            url = HISTORY_API + "?" + q
            if requests_made:
                time.sleep(sleep_s)
            ok = False
            for attempt in range(5):
                requests_made += 1
                try:
                    fetch(url, dest + ".tmp", retries=1, timeout=300)
                    with open(dest + ".tmp", encoding="utf-8") as f:
                        data = json.load(f)
                    os.replace(dest + ".tmp", dest)
                    ok = True
                    break
                except Exception as e:
                    if os.path.exists(dest + ".tmp"):
                        os.remove(dest + ".tmp")
                    event(log, "history", "retry", f"{name} attempt {attempt+1}: {e}")
                    time.sleep(30 * (attempt + 1))
            if not ok:
                event(log, "history", "fail", f"giving up at {name}")
                return
            total = data.get("totalResults", 0)
            n = len(data.get("cveChanges", []))
            record(log, dest, url, now_utc())
            event(log, "history", "ok",
                  f"{name}: {n} events (window total {total}), "
                  f"elapsed {(time.monotonic()-t0)/60:.1f} min")
            idx += per_page
    event(log, "history", "done", f"all windows fetched in {(time.monotonic()-t0)/60:.1f} min")


def step_kev(log):
    dest = os.path.join(EXTRA, "kev-data")
    if os.path.isdir(os.path.join(dest, ".git")):
        event(log, "kev", "skip", "clone exists")
        return
    git = shutil.which("git")
    if git:
        try:
            subprocess.run([git, "clone", "--no-checkout", KEV_GIT, dest], check=True)
            # checkout with symlinks/hooks irrelevant; data repo only
            subprocess.run([git, "-C", dest, "checkout"], check=True)
            log["files"]["kev-data"] = {"source_url": KEV_GIT, "date_utc": now_utc(),
                                        "downloaded_utc": now_utc()}
            event(log, "kev", "ok", "git clone " + KEV_GIT)
            return
        except Exception as e:
            event(log, "kev", "fail", f"git clone: {e}; falling back to CSV")
    out = os.path.join(EXTRA, "kev", "known_exploited_vulnerabilities.csv")
    try:
        fetch(KEV_CSV, out)
        record(log, out, KEV_CSV, now_utc())
        event(log, "kev", "ok", KEV_CSV)
    except Exception as e:
        event(log, "kev", "fail", f"{KEV_CSV}: {e}")


def simple(log, step, url, sub):
    dest = os.path.join(EXTRA, sub, os.path.basename(url))
    if os.path.exists(dest):
        return
    try:
        fetch(url, dest)
        record(log, dest, url, now_utc())
        event(log, step, "ok", url)
    except Exception as e:
        event(log, step, "fail", f"{url}: {e}")


# ---------------------------------------------------------------- manifest
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def count_epss(path):
    rows, cves = 0, set()
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#") or line.lower().startswith("cve,"):
                continue
            if line.strip():
                rows += 1
                cves.add(line.split(",", 1)[0].upper())
    return rows, len(cves)


def count_nvd(path):
    with gzip.open(path, "rb") as f:
        data = json.load(f)
    vulns = data.get("vulnerabilities", [])
    return len(vulns), len({v["cve"]["id"] for v in vulns})


def count_history(path):
    with open(path, encoding="utf-8") as f:
        ch = json.load(f).get("cveChanges", [])
    return len(ch), {c["change"]["cveId"] for c in ch}


def count_csv(path, cve_col):
    rows, cves = 0, set()
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        for r in csv.DictReader(f):
            found = CVE_RE.findall(r.get(cve_col) or "")
            if cve_col == "cveID":
                rows += 1
            elif found:
                rows += 1
            cves.update(x.upper() for x in found)
    return rows, len(cves)


def count_msf(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    mods, cves = 0, set()
    for m in data.values():
        found = [x.upper() for ref in (m.get("references") or [])
                 for x in CVE_RE.findall(str(ref))]
        if found:
            mods += 1
            cves.update(found)
    return mods, len(cves)


def step_manifest(log):
    rows = []
    files = {}
    for fn in sorted(os.listdir(EXTRA)):
        if fn.startswith("download_log") and fn.endswith(".json"):
            with open(os.path.join(EXTRA, fn), encoding="utf-8") as f:
                files.update(json.load(f).get("files", {}))

    def add(dataset, path, rc, uc, lic, url=None, date=None):
        meta = files.get(rel(path), {})
        rows.append({
            "dataset": dataset, "file": "data/extra/" + rel(path),
            "source_url": url or meta.get("source_url", ""),
            "snapshot_or_download_date_utc": date or meta.get("date_utc", ""),
            "row_count": rc, "unique_cve": uc,
            "size_bytes": os.path.getsize(path), "sha256": sha256(path),
            "license_note": lic})

    d = os.path.join(EXTRA, "epss")
    for fn in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if fn.endswith(".csv.gz"):
            p = os.path.join(d, fn)
            add("epss", p, *count_epss(p),
                "FIRST EPSS; free to use, cite FIRST.org/EPSS",
                date=fn[len("epss_scores-"):-len(".csv.gz")])
    d = os.path.join(EXTRA, "nvd")
    for fn in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if fn.endswith(".json.gz"):
            p = os.path.join(d, fn)
            add("nvd_feed", p, *count_nvd(p),
                "NVD public domain (US gov); not endorsed by NVD")
    d = os.path.join(EXTRA, "nvd_history")
    if os.path.isdir(d):
        tot_ev, tot_cves, pages = 0, set(), 0
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".json"):
                p = os.path.join(d, fn)
                n, c = count_history(p)
                tot_ev += n
                tot_cves |= c
                pages += 1
                add("nvd_history", p, n, len(c),
                    "NVD public domain (US gov); not endorsed by NVD")
        print(f"history: {pages} pages, {tot_ev} events, {len(tot_cves)} unique CVEs")
    kev_csv = os.path.join(EXTRA, "kev-data", "known_exploited_vulnerabilities.csv")
    if not os.path.exists(kev_csv):
        kev_csv = os.path.join(EXTRA, "kev", "known_exploited_vulnerabilities.csv")
    if os.path.exists(kev_csv):
        note = "CISA KEV; CC0 1.0"
        g = os.path.join(EXTRA, "kev-data")
        if os.path.isdir(os.path.join(g, ".git")):
            commits = subprocess.run(["git", "-C", g, "rev-list", "--count", "HEAD"],
                                     capture_output=True, text=True).stdout.strip()
            head = subprocess.run(["git", "-C", g, "log", "-1", "--format=%H %cI"],
                                  capture_output=True, text=True).stdout.strip()
            note += f"; git clone with {commits} commits, HEAD {head}"
        add("cisa_kev", kev_csv, *count_csv(kev_csv, "cveID"), note,
            url=KEV_GIT if "kev-data" in kev_csv else KEV_CSV,
            date=files.get("kev-data", {}).get("date_utc"))
    p = os.path.join(EXTRA, "exploitdb", "files_exploits.csv")
    if os.path.exists(p):
        add("exploitdb", p, *count_csv(p, "codes"),
            "Exploit-DB (OffSec) GPLv2 repo; row_count = rows with a CVE in codes")
    p = os.path.join(EXTRA, "metasploit", "modules_metadata_base.json")
    if os.path.exists(p):
        add("metasploit", p, *count_msf(p),
            "Rapid7 Metasploit Framework, BSD-3-Clause; row_count = modules referencing a CVE")
    out = os.path.join(EXTRA, "extra_manifest.csv")
    cols = ["dataset", "file", "source_url", "snapshot_or_download_date_utc",
            "row_count", "unique_cve", "size_bytes", "sha256", "license_note"]
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    event(log, "manifest", "ok", f"{len(rows)} rows -> {out}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--steps", default="epss,nvd,history,kev,exploitdb,metasploit,manifest")
    ap.add_argument("--history-budget-min", type=float, default=60)
    ap.add_argument("--log", default="download_log.json",
                    help="log file name under data/extra (use a separate one per parallel run)")
    a = ap.parse_args()
    global LOG
    LOG = os.path.join(EXTRA, a.log)
    os.makedirs(EXTRA, exist_ok=True)
    log = load_log()
    t0 = time.monotonic()
    for s in a.steps.split(","):
        s = s.strip()
        st = time.monotonic()
        if s == "epss":
            step_epss(log)
        elif s == "nvd":
            step_nvd(log)
        elif s == "history":
            step_history(log, a.history_budget_min)
        elif s == "kev":
            step_kev(log)
        elif s == "exploitdb":
            simple(log, "exploitdb", EXPLOITDB, "exploitdb")
        elif s == "metasploit":
            simple(log, "metasploit", METASPLOIT, "metasploit")
        elif s == "manifest":
            step_manifest(log)
        else:
            sys.exit("unknown step " + s)
        event(log, s, "timing", f"{time.monotonic()-st:.1f} s")
    print(f"total {time.monotonic()-t0:.1f} s")


if __name__ == "__main__":
    main()
