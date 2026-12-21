"""One offline command from raw data to auditable experiment artifacts."""
import argparse
import csv
import ctypes
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from core import ROOT, inside, load_config, read_csv, sha256, write_csv, write_json


def verify_manifest(root=ROOT):
    rows = read_csv(root / "data_manifest.csv")
    if not rows:
        raise ValueError("Empty data manifest")
    seen = set()
    for row in rows:
        path = inside(root, row["file"].replace("\\", "/"))
        if path in seen:
            raise ValueError("Duplicate manifest file")
        seen.add(path)
        if sha256(path) != row["sha256"]:
            raise ValueError(f"SHA256 mismatch: {row['file']}")
    return rows


def peak_memory_bytes():
    if os.name == "nt":
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [(n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        if psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            return counters.PeakWorkingSetSize
        return None
    import resource
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return value if sys.platform == "darwin" else value*1024


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--output", type=Path, help="New, empty run directory; existing files are never overwritten")
    args = parser.parse_args()
    config = load_config(args.config)
    output = args.output or ROOT / "experiments" / datetime.now(timezone.utc).strftime("run_%Y%m%dT%H%M%S%fZ")
    if output.exists() and any(output.iterdir()):
        raise ValueError("Output directory is not empty; choose a new run directory")
    output.mkdir(parents=True, exist_ok=True)
    metadata = {"status": "running", "started_at_utc": datetime.now(timezone.utc).isoformat(), "python": sys.version, "os": platform.platform(), "processor": platform.processor(), "logical_cpus": os.cpu_count(), "config_sha256": sha256(args.config), "source_sha256": {p.name: sha256(p) for p in sorted((ROOT/'src').glob('*.py'))}, "third_party_dependencies": [], "stages": []}
    write_json(output / "config.used.json", config)
    start = time.perf_counter()
    try:
        stage = time.perf_counter()
        manifest = verify_manifest()
        listed = {row["file"].replace("\\", "/") for row in manifest}
        required = config["sources"]["nvd"] + [config["sources"]["epss"], config["sources"]["kev"]]
        if set(required)-listed:
            raise ValueError("Configured source absent from verified manifest")
        write_csv(output / "input_manifest.csv", manifest)
        metadata["stages"].append({"name": "verify", "seconds": time.perf_counter()-stage})
        print("Manifest verified", flush=True)
        stage = time.perf_counter()
        test = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "discover", "-s", str(ROOT/"tests"), "-v"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        (output/"tests.log").write_text(test.stdout+test.stderr, encoding="utf-8")
        if test.returncode:
            raise RuntimeError("Tests failed; see tests.log")
        metadata["stages"].append({"name": "tests", "seconds": time.perf_counter()-stage})
        print("Tests passed", flush=True)
        from prepare_data import build
        stage = time.perf_counter()
        records, audit = build(config, output)
        metadata["stages"].append({"name": "prepare", "seconds": time.perf_counter()-stage})
        print(f"Prepared {len(records)} candidates", flush=True)
        from evaluate import evaluate
        stage = time.perf_counter()
        evaluate(records, config, output)
        metadata["stages"].append({"name": "evaluate", "seconds": time.perf_counter()-stage})
        metadata["status"] = "completed"
    except Exception as error:
        metadata["status"] = "failed"
        metadata["error"] = str(error)
        raise
    finally:
        metadata["elapsed_seconds"] = time.perf_counter()-start
        metadata["peak_process_memory_bytes"] = peak_memory_bytes()
        metadata["memory_scope"] = "Peak resident working set of pipeline process; excludes test subprocess; not GPU memory"
        write_json(output / "run_metadata.json", metadata)
    write_csv(output / "artifact_manifest.csv", [{"file":str(p.relative_to(output)), "sha256":sha256(p)} for p in sorted(output.rglob("*")) if p.is_file()])
    print(f"Completed: {output}", flush=True)


if __name__ == "__main__":
    main()
