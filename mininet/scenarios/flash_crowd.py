"""Skenario flash crowd: lonjakan koneksi sah bersamaan ke server utama.

Ketiga client membuka iperf3 paralel (-P stream) ke srv selama fase ini,
di atas trafik sah latar. Ini proksi flash crowd dengan hanya 3 host sah
(keterbatasan dicatat di README). Tujuan: mengukur false positive
detektor entropi saat lonjakan sah menyerupai serangan.
Manual di CLI Mininet setara dengan:
  c1 iperf3 -c 10.0.0.100 -p 5221 -P 8 -t 30 &
  (idem c2 port 5222, c3 port 5223)
"""
import time

import config

NAME = "flash_crowd"
IS_ATTACK = False


def run_phase(hosts, duration_s, pps, outdir, rand_source=False):
    start = time.time()
    # Server iperf3 khusus flash (port terpisah agar tidak bentrok
    # dengan server trafik sah latar yang sedang melayani client).
    for port in config.FLASH_IPERF_PORTS.values():
        hosts["srv"].cmd(f"iperf3 -s -p {port} -D --logfile "
                         f"{outdir}/iperf_server_flash_{port}.log")
    procs = []
    for name, port in config.FLASH_IPERF_PORTS.items():
        cmd = (f"iperf3 -c {config.TARGET_IP} -p {port} "
               f"-P {config.FLASH_PARALLEL_STREAMS} -t {duration_s} "
               f"--json > {outdir}/iperf_flash_{name}.json 2> "
               f"{outdir}/iperf_flash_{name}.err")
        procs.append(hosts[name].popen(["bash", "-c", cmd]))
    for proc in procs:
        proc.wait()
    return {"attack_start": start, "attack_stop": time.time(),
            "attack_pps_per_attacker": 0, "rand_source": False}
