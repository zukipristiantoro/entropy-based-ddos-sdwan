#!/usr/bin/env python3
"""Analisis log hasil run Mininet menjadi summary CSV.

Membaca setiap subdirektori run di bawah direktori hasil (yang berisi
scenario.json, detector.csv, iperf_*.json, ping_c1.log, mitigation.csv)
dan menghitung:
  - throughput trafik sah per client + total (iperf3 JSON)
  - packet loss trafik sah latar UDP (iperf_bg_*.json, lost_percent)
    dan retransmisi TCP c1
  - latency ping c1->srv: rata-rata dan p95 (ms)
  - detection time = alarm pertama detektor - attack_start
  - false positive rate pada skenario normal/flash_crowd
    (jendela alarm / total jendela selama fase skenario)
  - mitigation delay = mitigasi diterapkan - alarm pertama

Format kolom summary CSV ini adalah format tetap untuk analisis
lanjutan (jangan diubah tanpa menyelaraskan analisis berikutnya):
  run_dir,scenario,mitigation,rep,throughput_c1_mbps,
  throughput_total_mbps,legit_loss_percent,tcp_retransmits_c1,
  latency_ms_mean,latency_ms_p95,detection_time_s,mitigation_delay_s,
  alarm_windows,total_windows,false_positive_rate

Contoh:
  python3 analyze_logs.py results/20261225_120000
  python3 analyze_logs.py results/20261225_120000 --out summary.csv
"""
import argparse
import csv
import json
import os
import re
import statistics
import sys

COLUMNS = ["run_dir", "scenario", "mitigation", "rep",
           "throughput_c1_mbps", "throughput_total_mbps",
           "legit_loss_percent", "tcp_retransmits_c1",
           "latency_ms_mean", "latency_ms_p95",
           "detection_time_s", "mitigation_delay_s",
           "alarm_windows", "total_windows", "false_positive_rate"]


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def iperf_mbps(path):
    data = load_json(path)
    if not data:
        return None
    end = data.get("end", {})
    received = end.get("sum_received") or end.get("sum") or {}
    bps = received.get("bits_per_second")
    return bps / 1e6 if bps is not None else None


def iperf_udp_loss(path):
    data = load_json(path)
    if not data:
        return None
    summary = data.get("end", {}).get("sum", {})
    return summary.get("lost_percent")


def iperf_retransmits(path):
    data = load_json(path)
    if not data:
        return None
    return data.get("end", {}).get("sum_sent", {}).get("retransmits")


def ping_latencies(path):
    try:
        with open(path) as fh:
            text = fh.read()
    except OSError:
        return []
    return [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", text)]


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    idx = min(int(round(pct / 100 * len(ordered) + 0.5)) - 1,
              len(ordered) - 1)
    return ordered[max(idx, 0)]


def read_detector(path):
    rows = []
    try:
        with open(path, newline="") as fh:
            for row in csv.DictReader(fh):
                try:
                    rows.append((float(row["timestamp"]),
                                 int(float(row["alarm"]))))
                except (KeyError, TypeError, ValueError):
                    continue
    except OSError:
        pass
    return rows


def read_mitigation_applied(path):
    try:
        with open(path, newline="") as fh:
            for row in csv.DictReader(fh):
                if row.get("event") == "applied":
                    return float(row["timestamp"])
    except (OSError, KeyError, TypeError, ValueError):
        pass
    return None


def analyze_run(run_dir):
    meta = load_json(os.path.join(run_dir, "scenario.json")) or {}
    scenario = meta.get("scenario", "")
    # rep diambil dari akhir nama direktori bila berbentuk ..._rep3
    m = re.search(r"_rep(\d+)$", os.path.basename(run_dir.rstrip("/")))
    rep = m.group(1) if m else ""

    throughputs = {c: iperf_mbps(os.path.join(run_dir, f"iperf_{c}.json"))
                   for c in ("c1", "c2", "c3")}
    total = (sum(v for v in throughputs.values() if v is not None)
             if any(v is not None for v in throughputs.values()) else None)
    losses = [iperf_udp_loss(os.path.join(run_dir, f"iperf_bg_{c}.json"))
              for c in ("c2", "c3")]
    losses = [x for x in losses if x is not None]
    latencies = ping_latencies(os.path.join(run_dir, "ping_c1.log"))

    detector = read_detector(os.path.join(run_dir, "detector.csv"))
    attack_start = meta.get("attack_start")
    attack_stop = meta.get("attack_stop")
    first_alarm = next((ts for ts, alarm in detector if alarm), None)
    detection_time = (first_alarm - attack_start
                      if first_alarm is not None and attack_start else None)
    applied = read_mitigation_applied(os.path.join(run_dir,
                                                   "mitigation.csv"))
    mitigation_delay = (applied - first_alarm
                        if applied is not None and first_alarm else None)

    phase_rows = [(ts, a) for ts, a in detector
                  if attack_start and attack_stop
                  and attack_start <= ts <= attack_stop]
    alarm_windows = sum(a for _ts, a in phase_rows)
    total_windows = len(phase_rows)
    false_positive = None
    if scenario in ("normal", "flash_crowd") and total_windows:
        false_positive = alarm_windows / total_windows

    def fmt(value, digits=3):
        return f"{value:.{digits}f}" if isinstance(value, (int, float)) \
            and value is not None else ""

    return {
        "run_dir": os.path.basename(run_dir.rstrip("/")),
        "scenario": scenario,
        "mitigation": meta.get("mitigation", ""),
        "rep": rep,
        "throughput_c1_mbps": fmt(throughputs["c1"]),
        "throughput_total_mbps": fmt(total),
        "legit_loss_percent": fmt(statistics.mean(losses) if losses
                                  else None),
        "tcp_retransmits_c1": (iperf_retransmits(
            os.path.join(run_dir, "iperf_c1.json")) or ""),
        "latency_ms_mean": fmt(statistics.mean(latencies)
                               if latencies else None),
        "latency_ms_p95": fmt(percentile(latencies, 95)),
        "detection_time_s": fmt(detection_time),
        "mitigation_delay_s": fmt(mitigation_delay),
        "alarm_windows": alarm_windows if total_windows else "",
        "total_windows": total_windows if total_windows else "",
        "false_positive_rate": fmt(false_positive, 4),
    }


def find_runs(root):
    if os.path.exists(os.path.join(root, "scenario.json")):
        return [root]
    runs = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if os.path.isdir(path) and os.path.exists(
                os.path.join(path, "scenario.json")):
            runs.append(path)
    return runs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("results_dir", help="direktori hasil run_all.sh "
                                        "(atau satu direktori run)")
    ap.add_argument("--out", default=None,
                    help="path summary CSV (default: <results_dir>/summary.csv)")
    args = ap.parse_args(argv)

    runs = find_runs(args.results_dir)
    if not runs:
        sys.exit(f"tidak ada run (scenario.json) di {args.results_dir}")
    out = args.out or os.path.join(args.results_dir, "summary.csv")
    with open(out, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        for run_dir in runs:
            writer.writerow(analyze_run(run_dir))
    print(f"{len(runs)} run dianalisis -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
