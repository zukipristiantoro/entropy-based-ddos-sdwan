#!/usr/bin/env python3
"""Topologi Mininet SD-WAN + orkestrasi satu run eksperimen.

Topologi (setara simulator):
  c1 c2 c3 (client sah cabang) --\\
  a1 a2    (penyerang)          s1 == WAN1 MPLS 100Mbps/5ms == s2 -- srv
                                  s1 == WAN2 broadband 50/20 == s2 -- srv2
                                  s1 == WAN3 LTE 20/40 ======= s2 -- srv3
  s1 = SD-WAN edge cabang, s2 = SD-WAN edge HQ (OVS, fail-mode secure,
  flow eksplisit dari flows.py; tanpa Ryu -- lihat README).

Alamat IP: c1-c3 = 10.0.0.11-13, a1-a2 = 10.0.0.21-22,
srv/srv2/srv3 = 10.0.0.100-102, semua /24. Routing awal: semua trafik
ke HQ lewat WAN1; rerouting mitigasi memindahkan client sah ke WAN2/WAN3.

Dua cara pakai:
  # 1) satu run eksperimen penuh (dipakai run_all.sh)
  sudo python3 topology.py --scenario udp_flood --mitigation combined \
      --outdir results/manual_udp_combined
  # 2) CLI interaktif untuk eksplorasi manual
  sudo python3 topology.py --cli
"""
import argparse
import importlib
import json
import os
import signal
import subprocess
import sys
import time

import config
import flows

HERE = os.path.dirname(os.path.abspath(__file__))
SCENARIOS = ["normal", "flash_crowd", "udp_flood", "syn_flood", "icmp_flood"]
MITIGATIONS = ["none", "ratelimit", "reroute", "combined"]


def build_net():
    """Bangun dan start Mininet; kembalikan (net, hosts dict)."""
    try:
        from mininet.link import TCLink
        from mininet.net import Mininet
        from mininet.node import OVSSwitch
        from mininet.log import setLogLevel
    except ImportError as exc:
        sys.exit(f"Mininet tidak terpasang ({exc}). Lihat README bagian "
                 "instalasi; script ini harus jalan di laptop/VPS Linux "
                 "dengan sudo.")

    setLogLevel("warning")
    # controller=None: tidak ada controller eksternal; flow dipasang
    # eksplisit oleh script ini (lihat flows.py).
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=True)
    hosts = {}
    for name, ip in config.ALL_HOSTS.items():
        hosts[name] = net.addHost(name, ip=f"{ip}{config.NETMASK}")
    s1 = net.addSwitch(config.SW_BRANCH, failMode="secure")
    s2 = net.addSwitch(config.SW_HQ, failMode="secure")

    for name, port in config.PORTS_S1.items():
        net.addLink(hosts[name], s1, port2=port)
    for name, port in config.PORTS_S2.items():
        net.addLink(hosts[name], s2, port2=port)
    for wan in config.WAN_LINKS.values():
        net.addLink(s1, s2, port1=wan["port_s1"], port2=wan["port_s2"],
                    bw=wan["bw_mbps"], delay=f"{wan['delay_ms']}ms",
                    loss=wan["loss_pct"], use_htb=True)

    net.start()
    install_flows()
    return net, hosts


def install_flows():
    for switch, spec in flows.flow_specs(mitigation_active=False):
        subprocess.run(["ovs-ofctl", "add-flow", switch, spec], check=True)


def write_state(outdir):
    state = {
        "hosts": config.ALL_HOSTS,
        "ports_s1": config.PORTS_S1,
        "ports_s2": config.PORTS_S2,
        "wan_links": config.WAN_LINKS,
        "primary_wan": config.PRIMARY_WAN,
        "target_ip": config.TARGET_IP,
    }
    with open(os.path.join(outdir, "topology_state.json"), "w") as fh:
        json.dump(state, fh, indent=2)
    return state


def run_experiment(args):
    from scenarios import common
    scenario = importlib.import_module(f"scenarios.{args.scenario}")
    outdir = os.path.abspath(args.outdir)
    os.makedirs(outdir, exist_ok=True)
    total_legit_s = args.baseline + args.duration + args.cooldown

    net, hosts = build_net()
    detector_proc = mitigation_proc = None
    meta = {"scenario": args.scenario, "mitigation": args.mitigation,
            "qos_aware": args.qos_aware, "detector_mode": args.detector_mode,
            "baseline_s": args.baseline, "duration_s": args.duration,
            "cooldown_s": args.cooldown, "run_start": time.time()}
    try:
        write_state(outdir)
        alarm_file = os.path.join(outdir, "alarm.flag")
        if os.path.exists(alarm_file):
            os.remove(alarm_file)

        # Detektor + mitigasi (watch) jalan sebagai proses root di host,
        # di luar namespace Mininet; keduanya membaca/mengubah OVS & tc.
        detector_proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "detector.py"),
             "--out", os.path.join(outdir, "detector.csv"),
             "--alarm-file", alarm_file, "--mode", args.detector_mode],
            stdout=open(os.path.join(outdir, "detector_stdout.log"), "w"),
            stderr=subprocess.STDOUT)
        if args.mitigation != "none":
            cmd = [sys.executable, os.path.join(HERE, "mitigation.py"),
                   "--mode", args.mitigation, "--watch", alarm_file,
                   "--log", os.path.join(outdir, "mitigation.csv")]
            if not args.qos_aware:
                cmd.append("--no-qos-aware")
            mitigation_proc = subprocess.Popen(
                cmd,
                stdout=open(os.path.join(outdir, "mitigation_stdout.log"),
                            "w"),
                stderr=subprocess.STDOUT)

        # Fase 1: baseline (trafik sah saja; melatih EWMA detektor)
        legit_procs = common.start_legit_traffic(hosts, outdir,
                                                 total_legit_s)
        print(f"[{args.scenario}/{args.mitigation}] baseline "
              f"{args.baseline}s ...", flush=True)
        time.sleep(args.baseline)

        # Fase 2: skenario (serangan / flash crowd / normal)
        print(f"[{args.scenario}/{args.mitigation}] fase skenario "
              f"{args.duration}s ...", flush=True)
        meta.update(scenario.run_phase(hosts, args.duration, args.pps,
                                       outdir, args.rand_source))

        # Fase 3: cooldown
        print(f"[{args.scenario}/{args.mitigation}] cooldown "
              f"{args.cooldown}s ...", flush=True)
        time.sleep(args.cooldown)

        for proc in legit_procs:
            try:
                proc.wait(timeout=15)
            except Exception:
                proc.kill()
        meta["run_stop"] = time.time()
        common.write_scenario_meta(outdir, meta)
        print(f"selesai: {outdir}", flush=True)
    finally:
        for proc in (mitigation_proc, detector_proc):
            if proc is not None and proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        net.stop()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", choices=SCENARIOS, default="normal")
    ap.add_argument("--mitigation", choices=MITIGATIONS, default="none")
    ap.add_argument("--outdir", default="results/manual_run")
    ap.add_argument("--baseline", type=int, default=config.BASELINE_S)
    ap.add_argument("--duration", type=int, default=config.ATTACK_S,
                    help="durasi fase skenario/serangan (detik)")
    ap.add_argument("--cooldown", type=int, default=config.COOLDOWN_S)
    ap.add_argument("--pps", type=int, default=config.ATTACK_PPS_DEFAULT,
                    help="paket/detik per penyerang (hping3)")
    ap.add_argument("--rand-source", action="store_true",
                    help="hping3 --rand-source (IP sumber acak/spoof)")
    ap.add_argument("--detector-mode", choices=["static", "ewma", "both"],
                    default=config.DETECTOR_MODE_DEFAULT)
    ap.add_argument("--qos-aware", action="store_true", default=True)
    ap.add_argument("--no-qos-aware", dest="qos_aware",
                    action="store_false")
    ap.add_argument("--cli", action="store_true",
                    help="buka CLI Mininet interaktif (tanpa eksperimen)")
    args = ap.parse_args(argv)

    if os.geteuid() != 0:
        sys.exit("Harus dijalankan dengan sudo (Mininet/OVS butuh root).")
    if args.cli:
        from mininet.cli import CLI
        net, _hosts = build_net()
        try:
            CLI(net)
        finally:
            net.stop()
        return 0
    run_experiment(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
