#!/usr/bin/env python3
"""Detektor DDoS berbasis Shannon entropy untuk topologi Mininet SD-WAN.

Sumber statistik (pilih dengan --source):
  flows  (default) polling `ovs-ofctl dump-flows` pada s1+s2 tiap jendela;
         selisih n_packets per flow diagregasi per dst IP / src IP.
         Entropi dst port tidak tersedia pada mode ini (flow kami tidak
         mencocokkan tp_dst) dan kolomnya dikosongkan.
  tshark membaca keluaran `tshark -T fields` pada satu interface
         (mis. s1-eth11); memberi entropi dst IP, src IP, dan dst port
         per paket. Butuh tshark terpasang dan hak capture (sudo).

Aturan alarm (gabungan, agar tidak alarm hanya karena satu server):
  entropy_dst_ip < ambang  DAN  packet_rate > ambang rate.
Ambang statis dari config; ambang adaptif EWMA:
  entropy < mean_ewma - k*sigma   dan   rate > mean_rate + k*sigma_rate
Baseline EWMA hanya diperbarui pada jendela tanpa alarm (dibekukan saat
alarm agar tidak "teracuni" trafik serangan).

Keluaran:
  CSV per jendela: timestamp,entropy_dst_ip,entropy_src_ip,
    entropy_dst_port,packet_rate_pps,byte_rate_bps,alarm,threshold_entropy
  file alarm (--alarm-file): ditulis saat alarm pertama; dipantau
    mitigation.py mode --watch.
  log alarm teks di samping CSV (detector_alarms.log).

Contoh:
  sudo python3 detector.py --out results/run1/detector.csv \
      --alarm-file results/run1/alarm.flag --mode ewma
"""
import argparse
import csv
import math
import os
import re
import subprocess
import sys
import threading
import time
from collections import Counter, defaultdict

import config


def shannon_entropy(counter):
    """Entropi Shannon (bit) dari Counter {kunci: jumlah paket}."""
    total = sum(counter.values())
    if total <= 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total)
                for c in counter.values() if c > 0)


class Ewma:
    """Rata-rata dan simpangan baku EWMA (variansi rekursif)."""

    def __init__(self, alpha):
        self.alpha = alpha
        self.mean = None
        self.var = 0.0
        self.n = 0

    def update(self, x):
        if self.mean is None:
            self.mean = x
            self.var = 0.0
        else:
            delta = x - self.mean
            self.mean += self.alpha * delta
            self.var = (1 - self.alpha) * (self.var + self.alpha * delta ** 2)
        self.n += 1

    @property
    def sigma(self):
        return math.sqrt(max(self.var, 0.0))


# ---------------------------------------------------------------------------
# Sumber statistik: ovs-ofctl dump-flows
# ---------------------------------------------------------------------------
_FLOW_RE = re.compile(
    r"n_packets=(\d+),\s*n_bytes=(\d+),.*?(?:priority=\d+,)?"
    r"(?P<match>[a-z0-9_,.=/-]+?),\s*actions=")


def read_flows(switch):
    """Kembalikan {match_string: (n_packets, n_bytes)} untuk satu switch."""
    out = subprocess.run(["ovs-ofctl", "dump-flows", switch],
                         capture_output=True, text=True, timeout=10)
    flows = {}
    for line in out.stdout.splitlines():
        m = _FLOW_RE.search(line)
        if m:
            flows[m.group("match")] = (int(m.group(1)), int(m.group(2)))
    return flows


def _field(match, name):
    m = re.search(rf"{name}=([0-9.]+)", match)
    return m.group(1) if m else None


class FlowSource:
    """Delta counter flow s1 (ingress cabang) per jendela.

    Hanya s1 yang dihitung agar paket yang sama tidak terhitung dua kali
    (sekali di s1, sekali di s2). Flow return-path (dst = client) ikut
    terhitung; itu disengaja agar distribusi dst normal tersebar.
    """

    def __init__(self, switch=config.SW_BRANCH):
        self.switch = switch
        self.prev = read_flows(switch)

    def sample(self):
        cur = read_flows(self.switch)
        dst, src = Counter(), Counter()
        packets = bytes_ = 0
        for match, (pkts, byts) in cur.items():
            prev_pkts, prev_bytes = self.prev.get(match, (0, 0))
            d_pkts = max(pkts - prev_pkts, 0)
            d_bytes = max(byts - prev_bytes, 0)
            if d_pkts == 0:
                continue
            packets += d_pkts
            bytes_ += d_bytes
            dst_ip = _field(match, "nw_dst") or _field(match, "arp_tpa")
            src_ip = _field(match, "nw_src") or _field(match, "arp_spa")
            if dst_ip:
                dst[dst_ip] += d_pkts
            if src_ip:
                src[src_ip] += d_pkts
        self.prev = cur
        return dst, src, Counter(), packets, bytes_


# ---------------------------------------------------------------------------
# Sumber statistik: tshark
# ---------------------------------------------------------------------------
class TsharkSource:
    """Baca paket dari tshark pada satu interface; agregasi per jendela."""

    def __init__(self, interface):
        cmd = ["tshark", "-i", interface, "-l", "-n", "-T", "fields",
               "-e", "ip.dst", "-e", "ip.src",
               "-e", "tcp.dstport", "-e", "udp.dstport",
               "-e", "frame.len"]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True)
        self.lock = threading.Lock()
        self.dst, self.src, self.ports = Counter(), Counter(), Counter()
        self.packets = 0
        self.bytes_ = 0
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()

    def _reader(self):
        for line in self.proc.stdout:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 5:
                continue
            dst_ip, src_ip, tcp_port, udp_port, length = parts[:5]
            with self.lock:
                self.packets += 1
                self.bytes_ += int(length) if length.isdigit() else 0
                if dst_ip:
                    self.dst[dst_ip] += 1
                if src_ip:
                    self.src[src_ip] += 1
                port = tcp_port or udp_port
                if port:
                    self.ports[port] += 1

    def sample(self):
        with self.lock:
            result = (self.dst, self.src, self.ports,
                      self.packets, self.bytes_)
            self.dst, self.src, self.ports = Counter(), Counter(), Counter()
            self.packets = 0
            self.bytes_ = 0
        return result

    def close(self):
        self.proc.terminate()


# ---------------------------------------------------------------------------
# Loop utama detektor
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="path CSV keluaran")
    ap.add_argument("--alarm-file", default=None,
                    help="file flag yang ditulis saat alarm pertama")
    ap.add_argument("--mode", choices=["static", "ewma", "both"],
                    default=config.DETECTOR_MODE_DEFAULT)
    ap.add_argument("--source", choices=["flows", "tshark"], default="flows")
    ap.add_argument("--interface", default="s1-eth11",
                    help="interface untuk --source tshark")
    ap.add_argument("--switch", default=config.SW_BRANCH)
    ap.add_argument("--window", type=float, default=config.DETECTOR_WINDOW_S)
    ap.add_argument("--warmup", type=int,
                    default=config.DETECTOR_WARMUP_WINDOWS,
                    help="jendela baseline sebelum alarm boleh aktif")
    ap.add_argument("--static-threshold", type=float,
                    default=config.ENTROPY_STATIC_THRESHOLD)
    ap.add_argument("--min-rate-pps", type=float,
                    default=config.RATE_STATIC_MIN_PPS)
    ap.add_argument("--alpha", type=float, default=config.EWMA_ALPHA)
    ap.add_argument("--k-sigma", type=float, default=config.EWMA_K_SIGMA)
    ap.add_argument("--duration", type=float, default=0,
                    help="berhenti setelah N detik (0 = sampai dihentikan)")
    args = ap.parse_args(argv)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    alarm_log_path = os.path.join(os.path.dirname(os.path.abspath(args.out)),
                                  "detector_alarms.log")
    source = (FlowSource(args.switch) if args.source == "flows"
              else TsharkSource(args.interface))

    ent_ewma, rate_ewma = Ewma(args.alpha), Ewma(args.alpha)
    start = time.time()
    window_idx = 0
    alarm_written = False

    with open(args.out, "w", newline="") as fh, \
            open(alarm_log_path, "w") as alarm_log:
        writer = csv.writer(fh)
        writer.writerow(["timestamp", "entropy_dst_ip", "entropy_src_ip",
                         "entropy_dst_port", "packet_rate_pps",
                         "byte_rate_bps", "alarm", "threshold_entropy"])
        fh.flush()
        try:
            while True:
                time.sleep(args.window)
                now = time.time()
                dst, src, ports, packets, bytes_ = source.sample()
                ent_dst = shannon_entropy(dst)
                ent_src = shannon_entropy(src)
                ent_port = shannon_entropy(ports) if ports else ""
                pps = packets / args.window
                bps = bytes_ * 8 / args.window

                # Ambang yang berlaku pada jendela ini
                if args.mode == "static":
                    thr_ent, thr_rate = args.static_threshold, args.min_rate_pps
                elif ent_ewma.mean is None:
                    thr_ent, thr_rate = args.static_threshold, args.min_rate_pps
                else:
                    thr_ent = ent_ewma.mean - args.k_sigma * ent_ewma.sigma
                    thr_rate = rate_ewma.mean + args.k_sigma * rate_ewma.sigma
                    if args.mode == "both":
                        thr_ent = max(thr_ent, args.static_threshold)
                        thr_rate = max(thr_rate, args.min_rate_pps)

                alarm = int(window_idx >= args.warmup
                            and ent_dst < thr_ent and pps > thr_rate)

                writer.writerow([f"{now:.3f}", f"{ent_dst:.4f}",
                                 f"{ent_src:.4f}",
                                 f"{ent_port:.4f}" if ent_port != "" else "",
                                 f"{pps:.1f}", f"{bps:.0f}", alarm,
                                 f"{thr_ent:.4f}"])
                fh.flush()

                if alarm:
                    msg = (f"{now:.3f} ALARM entropy_dst={ent_dst:.3f} "
                           f"< thr={thr_ent:.3f} pps={pps:.0f} "
                           f"> thr_rate={thr_rate:.0f}\n")
                    alarm_log.write(msg)
                    alarm_log.flush()
                    print(msg, end="", flush=True)
                    if args.alarm_file and not alarm_written:
                        with open(args.alarm_file, "w") as af:
                            af.write(f"{now:.3f}\n")
                        alarm_written = True
                else:
                    # Baseline hanya dari jendela tanpa alarm
                    ent_ewma.update(ent_dst)
                    rate_ewma.update(pps)

                window_idx += 1
                if args.duration and now - start >= args.duration:
                    break
        except KeyboardInterrupt:
            pass
        finally:
            if isinstance(source, TsharkSource):
                source.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
