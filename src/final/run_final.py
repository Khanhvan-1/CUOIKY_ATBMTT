"""One-command entry point for the DT137 final-term pipeline.

    python -X utf8 src/final/run_final.py                  # build panel + evaluate + figures
    python -X utf8 src/final/run_final.py --panel experiments/final_X/dataset/panel.csv.gz   # reuse a panel
    python -X utf8 src/final/run_final.py --quick          # 3 seeds, 200 bootstrap (smoke run)

Writes experiments/final_<UTC>/ with dataset/, results/, figures/, run_manifest.json.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import evaluate_final  # noqa: E402
import figures  # noqa: E402
import pit_build  # noqa: E402
import vendor_risk  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def peak_memory_mb():
    try:
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        c = PMC()
        c.cb = ctypes.sizeof(PMC)
        k32, psapi = ctypes.WinDLL("kernel32"), ctypes.WinDLL("psapi")
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return round(c.PeakWorkingSetSize / 2 ** 20, 1)
    except Exception:
        try:
            import resource
            return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
        except Exception:
            return None


def input_files(cfg):
    s = cfg["sources"]
    files = [s["kev"], s["exploitdb"], s["metasploit"]] + s["nvd_snapshots"] + s["nvd_lookup_feeds"]
    hist = os.path.join(ROOT, s["nvd_history_dir"])
    files += [os.path.relpath(os.path.join(hist, f), ROOT) for f in sorted(os.listdir(hist)) if f.endswith(".json")]
    ep = os.path.join(ROOT, s["epss_dir"])
    files += [os.path.relpath(os.path.join(ep, f), ROOT) for f in sorted(os.listdir(ep))]
    mid = cfg.get("midterm_cutoff")
    if mid:
        files.append(os.path.join(mid["epss_dir"], f"epss_scores-{mid['epss_date']}.csv.gz"))
        files.append(mid["candidates"])
    return [f.replace("\\", "/") for f in files]


def versions():
    out = {"python": sys.version.split()[0], "platform": platform.platform(), "processor": platform.processor()}
    for mod in ("numpy", "pandas", "sklearn", "scipy", "matplotlib", "shap"):
        try:
            out[mod] = __import__(mod).__version__
        except Exception:
            out[mod] = None
    return out


def run_tests(run_dir):
    r = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-v"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    with open(os.path.join(run_dir, "tests.log"), "w", encoding="utf-8") as f:
        f.write(r.stdout + r.stderr)
    return r.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default=os.path.join(ROOT, "config_final.json"))
    ap.add_argument("--output", default=None)
    ap.add_argument("--panel", default=None, help="reuse an existing panel.csv.gz (skips the replay)")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--skip-tests", action="store_true")
    ap.add_argument("--skip-checksums", action="store_true")
    a = ap.parse_args()
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = a.output or os.path.join(ROOT, "experiments", f"final_{stamp}")
    if os.path.exists(run_dir) and os.listdir(run_dir):
        sys.exit(f"Output folder not empty: {run_dir}")
    os.makedirs(run_dir, exist_ok=True)
    logf = open(os.path.join(run_dir, "run.log"), "w", encoding="utf-8")

    def log(msg):
        line = f"[{datetime.now(timezone.utc):%H:%M:%S}] {msg}"
        print(line, flush=True)
        logf.write(line + "\n")
        logf.flush()

    t_all = time.time()
    timing = {}
    shutil.copy(a.config, os.path.join(run_dir, "config_final.used.json"))
    if not a.skip_tests:
        t0 = time.time()
        rc = run_tests(run_dir)
        timing["tests_s"] = round(time.time() - t0, 1)
        log(f"unit tests exit code {rc}")
        if rc != 0:
            sys.exit("Unit tests failed; see tests.log")
    ds = os.path.join(run_dir, "dataset")
    t0 = time.time()
    if a.panel:
        os.makedirs(ds, exist_ok=True)
        src_dir = os.path.dirname(os.path.abspath(a.panel))
        for name in ("panel.csv.gz", "cutoff_counts.csv", "data_audit.json"):
            shutil.copy(os.path.join(src_dir, name), os.path.join(ds, name))
        log(f"reused panel from {src_dir}")
    else:
        log("building point-in-time panel ...")
        pit_build.build_panel(ROOT, cfg, ds, log)
    timing["panel_s"] = round(time.time() - t0, 1)
    t0 = time.time()
    summary = evaluate_final.run(os.path.join(ds, "panel.csv.gz"), cfg, run_dir, log, quick=a.quick)
    timing["evaluation_s"] = round(time.time() - t0, 1)
    t0 = time.time()
    df = evaluate_final.load_panel(os.path.join(ds, "panel.csv.gz"))
    last_test = max(c for c in df.loc[df.panel == "pit", "cutoff"].unique() if c <= cfg["split"]["test"][1])
    vendor_risk.run(df, last_test, cfg, os.path.join(run_dir, "results"))
    del df
    timing["vendor_risk_s"] = round(time.time() - t0, 1)
    t0 = time.time()
    figs = figures.all_figures(run_dir, cfg)
    timing["figures_s"] = round(time.time() - t0, 1)
    log(f"figures: {figs}")
    t0 = time.time()
    inputs = []
    for rel in input_files(cfg):
        p = os.path.join(ROOT, rel)
        inputs.append({"file": rel, "bytes": os.path.getsize(p),
                       "sha256": None if a.skip_checksums else sha256(p)})
    arts = []
    for base, _, files in os.walk(run_dir):
        for f in files:
            p = os.path.join(base, f)
            if f in ("run_manifest.json", "run.log"):
                continue
            arts.append({"file": os.path.relpath(p, run_dir).replace("\\", "/"), "bytes": os.path.getsize(p),
                         "sha256": sha256(p)})
    code = [{"file": os.path.relpath(os.path.join(HERE, f), ROOT).replace("\\", "/"), "sha256": sha256(os.path.join(HERE, f))}
            for f in sorted(os.listdir(HERE)) if f.endswith(".py")]
    timing["checksums_s"] = round(time.time() - t0, 1)
    timing["total_s"] = round(time.time() - t_all, 1)
    try:
        run_rel = os.path.relpath(run_dir, ROOT).replace("\\", "/")
    except ValueError:
        run_rel = run_dir
    manifest = {"dataset_name": cfg["dataset_name"], "run_dir": run_rel,
                "started_utc": stamp, "finished_utc": datetime.now(timezone.utc).isoformat(),
                "quick_mode": a.quick, "seeds": summary["frozen"]["seeds"],
                "bootstrap_resamples": summary["bootstrap_resamples"], "tie_break_seed": cfg["tie_break_seed"],
                "environment": versions(), "timing_s": {**timing, **{k: round(v, 1) for k, v in summary["timing"].items()}},
                "peak_memory_mb": peak_memory_mb(), "code": code, "inputs": inputs, "artifacts": arts}
    with open(os.path.join(run_dir, "run_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    log(f"done in {timing['total_s']} s -> {run_dir}")
    logf.close()


if __name__ == "__main__":
    main()
