#!/usr/bin/env python3
"""Mitigasi DDoS: rate limiting + rerouting, dengan mode ablasi.

Mode ablasi (--mode):
  none       tanpa mitigasi (baseline ablasi; tidak melakukan apa-apa)
  ratelimit  hanya rate limiting flow penyerang
  reroute    hanya rerouting trafik sah ke link alternatif
  combined   keduanya

Rate limiting -- pilihan paling portabel: `tc` ingress police pada
interface switch yang menghadap penyerang (s1-eth4, s1-eth5). Alternatif
OVS meter (`ovs-ofctl add-meter`) tidak dipilih karena dukungan meter
bergantung versi OVS/datapath dan sering tidak tersedia di OVS paket
distro; tc police tersedia di semua kernel Linux modern. HTB egress
tidak dipakai agar tidak bertabrakan dengan qdisc TCLink Mininet pada
interface WAN.

Rerouting: memodifikasi flow prioritas-200 per client sah (lihat
flows.py) dari WAN1 ke WAN2 (kritis) / WAN3 (bulk) bila --qos-aware,
atau semuanya ke WAN2 bila tidak. Trafik penyerang tidak diubah dan
tetap di WAN1 yang terserang.

Cara pakai:
  # terapkan / lepas langsung (uji manual)
  sudo python3 mitigation.py --mode combined --action apply
  sudo python3 mitigation.py --mode combined --action remove
  # pantau file alarm detektor, terapkan sekali saat alarm muncul
  sudo python3 mitigation.py --mode combined --watch results/run1/alarm.flag \
      --log results/run1/mitigation.csv
  # lihat perintah tanpa menjalankan (aman di mesin mana pun)
  python3 mitigation.py --mode combined --action apply --dry-run
"""
import argparse
import csv
import os
import subprocess
import sys
import time

import config
import flows


def attacker_interfaces():
    """Nama interface s1 yang menghadap penyerang (konvensi Mininet)."""
    return [f"{config.SW_BRANCH}-eth{config.PORTS_S1[name]}"
            for name in config.ATTACKERS]


def build_commands(mode, action, qos_aware=True):
    """Daftar perintah (argv) untuk apply/remove; murni, bisa di-dry-run."""
    cmds = []
    if mode == "none":
        return cmds
    if mode in ("ratelimit", "combined"):
        for intf in attacker_interfaces():
            if action == "apply":
                cmds.append(["tc", "qdisc", "add", "dev", intf, "ingress"])
                cmds.append([
                    "tc", "filter", "add", "dev", intf,
                    "parent", "ffff:", "protocol", "ip", "prio", "1", "u32",
                    "match", "ip", "dst", f"{config.TARGET_IP}/32",
                    "police", "rate", f"{config.RATE_LIMIT_MBPS}mbit",
                    "burst", config.RATE_LIMIT_BURST, "drop",
                    "flowid", ":1"])
            else:
                cmds.append(["tc", "qdisc", "del", "dev", intf, "ingress"])
    if mode in ("reroute", "combined"):
        active = action == "apply"
        for switch, spec in flows.flow_specs(mitigation_active=active,
                                             qos_aware=qos_aware):
            # add-flow mengganti flow dengan match+prioritas yang sama;
            # memasang ulang seluruh set membuat apply/remove idempoten.
            cmds.append(["ovs-ofctl", "add-flow", switch, spec])
    return cmds


def run_commands(cmds, dry_run=False):
    for cmd in cmds:
        print("+", " ".join(cmd), flush=True)
        if dry_run:
            continue
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            # Kegagalan sebagian (mis. qdisc sudah ada / sudah terhapus)
            # dicatat tapi tidak menghentikan mitigasi lain.
            print(f"  ! rc={result.returncode} {result.stderr.strip()}",
                  file=sys.stderr, flush=True)


def log_event(log_path, event, mode):
    if not log_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
    new_file = not os.path.exists(log_path)
    with open(log_path, "a", newline="") as fh:
        writer = csv.writer(fh)
        if new_file:
            writer.writerow(["timestamp", "event", "mode"])
        writer.writerow([f"{time.time():.3f}", event, mode])


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mode", choices=["none", "ratelimit", "reroute",
                                       "combined"], required=True)
    ap.add_argument("--action", choices=["apply", "remove"], default="apply")
    ap.add_argument("--qos-aware", action="store_true", default=True,
                    help="trafik kritis ke WAN2, bulk ke WAN3 (default)")
    ap.add_argument("--no-qos-aware", dest="qos_aware",
                    action="store_false",
                    help="semua trafik sah ke WAN2")
    ap.add_argument("--watch", metavar="ALARM_FILE", default=None,
                    help="pantau file alarm detektor; apply saat muncul, "
                         "remove saat proses dihentikan (SIGTERM/Ctrl-C)")
    ap.add_argument("--log", default=None, help="CSV log kejadian mitigasi")
    ap.add_argument("--dry-run", action="store_true",
                    help="cetak perintah saja, jangan jalankan")
    args = ap.parse_args(argv)

    if args.watch:
        print(f"menunggu alarm di {args.watch} (mode={args.mode})",
              flush=True)
        applied = False
        try:
            while True:
                if not applied and os.path.exists(args.watch):
                    run_commands(build_commands(args.mode, "apply",
                                                args.qos_aware),
                                 args.dry_run)
                    log_event(args.log, "applied", args.mode)
                    applied = True
                    print("mitigasi diterapkan", flush=True)
                time.sleep(0.2)
        except KeyboardInterrupt:
            pass
        finally:
            if applied:
                run_commands(build_commands(args.mode, "remove",
                                            args.qos_aware), args.dry_run)
                log_event(args.log, "removed", args.mode)
        return 0

    run_commands(build_commands(args.mode, args.action, args.qos_aware),
                 args.dry_run)
    log_event(args.log, "applied" if args.action == "apply" else "removed",
              args.mode)
    return 0


if __name__ == "__main__":
    sys.exit(main())
