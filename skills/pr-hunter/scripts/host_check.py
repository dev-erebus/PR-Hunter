#!/usr/bin/env python3
"""PR-Hunter host environment probe.

Detects CPU, RAM, load, and disk resources to route adversarial work:
  LOCAL              -- powerful enough for local adversarial testing
  AGENT_SERVER_OR_CI -- offload heavy work to CI / agent server

Supports --workload standard|sanitizer and --json output.
Exit codes:
  0 = probe succeeded
  2 = fatal CLI / probe error

Zero mandatory external dependencies (optional psutil with stdlib fallback).
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys


def _cpu_count():
    return os.cpu_count() or 1


def _probe_resources():
    """Return (total_gb, avail_gb, cpu_load_pct, source) using psutil or stdlib fallback."""
    cpus = _cpu_count()

    try:
        import psutil

        vm = psutil.virtual_memory()
        total_gb = round(vm.total / (1024 ** 3), 1)
        avail_gb = round(vm.available / (1024 ** 3), 1)
        cpu_load = round(float(psutil.cpu_percent(interval=0.1)), 1)
        return total_gb, avail_gb, cpu_load, "psutil"
    except ImportError:
        pass
    except Exception:
        pass

    total_gb = 0.0
    avail_gb = 0.0
    cpu_load = None

    if sys.platform.startswith("linux"):
        try:
            meminfo = {}
            with open("/proc/meminfo", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        val_parts = parts[1].strip().split()
                        if val_parts and val_parts[0].isdigit():
                            meminfo[parts[0].strip()] = int(val_parts[0])
            if "MemTotal" in meminfo:
                total_gb = round(meminfo["MemTotal"] / (1024 ** 2), 1)
            avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            if avail_kb:
                avail_gb = round(avail_kb / (1024 ** 2), 1)
        except OSError:
            pass
    elif sys.platform == "win32":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(stat)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_gb = round(stat.ullTotalPhys / (1024 ** 3), 1)
                avail_gb = round(stat.ullAvailPhys / (1024 ** 3), 1)
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            r = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                shell=False,
            )
            if r.returncode == 0 and r.stdout.strip().isdigit():
                total_gb = round(int(r.stdout.strip()) / (1024 ** 3), 1)
                avail_gb = round(total_gb * 0.5, 1)
        except Exception:
            pass

    try:
        load_1m = os.getloadavg()[0]
        cpu_load = round(min(100.0, (load_1m / max(1, cpus)) * 100.0), 1)
    except (OSError, AttributeError):
        cpu_load = None

    return total_gb, avail_gb, cpu_load, "stdlib_fallback"


def _disk_free_gb(path="."):
    """Free disk space in GB."""
    try:
        usage = shutil.disk_usage(path)
        return round(usage.free / (1024 ** 3), 1)
    except Exception:
        return 0.0


def evaluate_host(
    cpus,
    total_gb,
    avail_gb,
    disk_free_gb,
    cpu_load,
    source,
    os_name,
    workload="standard",
):
    """Pure routing logic evaluating host capacity for standard or sanitizer workloads."""
    if workload not in ("standard", "sanitizer"):
        raise ValueError("Invalid workload '{}'; expected 'standard' or 'sanitizer'".format(workload))

    high_load = (cpu_load is not None) and (cpu_load >= 70.0)

    if workload == "sanitizer":
        strong_local = (
            (cpus >= 4)
            and (avail_gb >= 12.0)
            and (disk_free_gb >= 10.0)
            and (not high_load)
        )
        if strong_local:
            route = "LOCAL"
            workers = min(4, max(1, int(avail_gb // 6)))
            budget = 40 if avail_gb >= 24.0 else 25
        else:
            route = "AGENT_SERVER_OR_CI"
            workers = 1
            budget = 15
    else:
        strong_local = (
            (cpus >= 4)
            and (avail_gb >= 6.0)
            and (disk_free_gb >= 5.0)
            and (not high_load)
        )
        if strong_local:
            route = "LOCAL"
            workers = min(4, max(2, cpus // 2), max(1, int(avail_gb // 3)))
            budget = 60 if avail_gb >= 12.0 else 30
        else:
            route = "AGENT_SERVER_OR_CI"
            workers = 1
            budget = 15

    if route == "LOCAL":
        guidance = (
            "Host qualifies for LOCAL {} testing: run up to {} scenarios "
            "using {} worker(s) ({} GiB avail RAM, {} GiB free disk)."
        ).format(workload, budget, workers, avail_gb, disk_free_gb)
    else:
        guidance = (
            "Host is constrained for {} workload ({} CPUs, {} GiB avail RAM, "
            "{} GiB free disk, cpu_load={}): route heavy runs to AGENT_SERVER_OR_CI "
            "and cap local smoke checks at {} scenarios with 1 worker."
        ).format(workload, cpus, avail_gb, disk_free_gb, cpu_load, budget)

    return {
        "source": source,
        "platform": os_name,
        "cpus": cpus,
        "total_ram_gb": total_gb,
        "avail_ram_gb": avail_gb,
        "cpu_load": cpu_load,
        "disk_free_gb": disk_free_gb,
        "workload": workload,
        "route": route,
        "recommended_workers": workers,
        "local_scenario_budget": budget,
        "guidance": guidance,
    }


def probe(workload="standard"):
    """Probe current host environment and return locked routing dictionary."""
    cpus = _cpu_count()
    total_gb, avail_gb, cpu_load, source = _probe_resources()
    disk = _disk_free_gb()
    return evaluate_host(
        cpus=cpus,
        total_gb=total_gb,
        avail_gb=avail_gb,
        disk_free_gb=disk,
        cpu_load=cpu_load,
        source=source,
        os_name=platform.system(),
        workload=workload,
    )


def main():
    parser = argparse.ArgumentParser(
        description="PR-Hunter host environment probe"
    )
    parser.add_argument(
        "--workload",
        choices=("standard", "sanitizer"),
        default="standard",
        help="Workload intensity profile (default: standard)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Machine-readable JSON output"
    )
    args = parser.parse_args()

    try:
        result = probe(workload=args.workload)
    except Exception as exc:
        if args.json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print("ERROR: {}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        load_str = "{}%".format(result["cpu_load"]) if result["cpu_load"] is not None else "N/A"
        print("PR-Hunter Host Check ({})".format(result["workload"]))
        print("  Platform:              {}".format(result["platform"]))
        print("  CPUs:                  {}".format(result["cpus"]))
        print("  RAM (total / avail):   {} GB / {} GB".format(
            result["total_ram_gb"], result["avail_ram_gb"]
        ))
        print("  CPU Load:              {}".format(load_str))
        print("  Disk free:             {} GB".format(result["disk_free_gb"]))
        print("  Probe source:          {}".format(result["source"]))
        print("  --------------------------")
        print("  ROUTE:                 {}".format(result["route"]))
        print("  RECOMMENDED_WORKERS:   {}".format(result["recommended_workers"]))
        print("  LOCAL_SCENARIO_BUDGET: {}".format(result["local_scenario_budget"]))
        print("  GUIDANCE:              {}".format(result["guidance"]))

    sys.exit(0)


if __name__ == "__main__":
    main()
