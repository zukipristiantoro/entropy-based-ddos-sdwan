"""Helper bersama skenario: trafik sah latar, probe latency, timestamp.

Semua fungsi menerima objek host Mininet (duck typing; modul ini tidak
mengimpor mininet agar bisa di-compile/diperiksa di mesin tanpa Mininet).
Perintah dijalankan di namespace host lewat host.cmd()/host.popen().
"""
import json
import os
import time

import config


def check_target(ip):
    """Pengaman: serangan hanya boleh ke subnet topologi lokal."""
    if not ip.startswith(config.SUBNET_PREFIX):
        raise ValueError(
            f"target {ip} di luar subnet topologi {config.SUBNET_PREFIX}0/24; "
            "hping3 flood hanya boleh di dalam Mininet lokal")


def write_scenario_meta(outdir, meta):
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "scenario.json"), "w") as fh:
        json.dump(meta, fh, indent=2)


def start_legit_traffic(hosts, outdir, duration_s):
    """Trafik sah yang selalu jalan: iperf3 TCP c1/c2/c3 -> srv,
    iperf3 UDP latar c2->srv2 dan c3->srv3 (penyebar distribusi dst IP),
    dan ping probe c1 -> srv. Mengembalikan daftar proses latar.

    Hasil iperf3 client ditulis JSON per client (iperf_c1.json, dst.)
    untuk dihitung analyze_logs.py.
    """
    procs = []
    srv = hosts["srv"]
    for name, port in config.IPERF_PORTS.items():
        srv.cmd(f"iperf3 -s -p {port} -D --logfile "
                f"{outdir}/iperf_server_{name}.log")
    for srv_name, port in config.IPERF_BG_PORTS.items():
        hosts[srv_name].cmd(f"iperf3 -s -p {port} -D --logfile "
                            f"{outdir}/iperf_server_{srv_name}.log")

    for name, port in config.IPERF_PORTS.items():
        cmd = (f"iperf3 -c {config.TARGET_IP} -p {port} "
               f"-t {duration_s} -b {config.LEGIT_TCP_MBPS}M "
               f"--json > {outdir}/iperf_{name}.json 2> "
               f"{outdir}/iperf_{name}.err")
        procs.append(hosts[name].popen(["bash", "-c", cmd]))

    bg_pairs = [("c2", "srv2"), ("c3", "srv3")]
    for client, srv_name in bg_pairs:
        cmd = (f"iperf3 -c {config.SERVERS[srv_name]} "
               f"-p {config.IPERF_BG_PORTS[srv_name]} -u "
               f"-t {duration_s} -b {config.LEGIT_BG_UDP_MBPS}M "
               f"--json > {outdir}/iperf_bg_{client}.json 2>/dev/null")
        procs.append(hosts[client].popen(["bash", "-c", cmd]))

    ping_cmd = (f"ping -i {config.PING_INTERVAL_S} -w {duration_s} "
                f"{config.TARGET_IP} > {outdir}/ping_c1.log 2>&1")
    procs.append(hosts["c1"].popen(["bash", "-c", ping_cmd]))
    return procs


def hping3_interval_us(pps):
    """Konversi paket/detik ke argumen -i u<mikrodetik> hping3."""
    if pps <= 0:
        raise ValueError("pps harus > 0")
    return max(int(1_000_000 / pps), 1)


def start_hping3_flood(hosts, scenario, duration_s, pps, outdir,
                       rand_source=False):
    """Jalankan hping3 flood dari a1 dan a2 ke TARGET_IP.

    Rate diatur lewat -i u<us> (bukan --flood yang tak terkendali).
    Durasi dibatasi `timeout` agar proses pasti berhenti.
    """
    check_target(config.TARGET_IP)
    interval = hping3_interval_us(pps)
    port = config.ATTACK_DST_PORT[scenario]
    flags = {
        "udp_flood": f"--udp -p {port}",
        "syn_flood": f"-S -p {port}",
        "icmp_flood": "--icmp",
    }[scenario]
    if rand_source:
        flags += " --rand-source"
    procs = []
    for name in config.ATTACKERS:
        cmd = (f"timeout {duration_s} hping3 {flags} -i u{interval} "
               f"{config.TARGET_IP} > {outdir}/hping3_{name}.log 2>&1")
        procs.append(hosts[name].popen(["bash", "-c", cmd]))
    return procs


def run_attack_phase(hosts, scenario, duration_s, pps, outdir,
                     rand_source=False):
    """Jalankan fase serangan; catat timestamp mulai/berhenti (epoch).

    Timestamp inilah acuan detection time di analyze_logs.py:
    detection_time = alarm_pertama_detektor - attack_start.
    """
    start = time.time()
    procs = start_hping3_flood(hosts, scenario, duration_s, pps, outdir,
                               rand_source)
    for proc in procs:
        proc.wait()
    stop = time.time()
    return {"attack_start": start, "attack_stop": stop,
            "attack_pps_per_attacker": pps, "rand_source": rand_source}
