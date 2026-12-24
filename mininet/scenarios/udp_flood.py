"""Skenario UDP flood ke port 53 server utama.

Dijalankan topology.py pada fase serangan; trafik sah latar tetap jalan
(lihat scenarios/common.py). Manual di CLI Mininet setara dengan:
  a1 timeout 30 hping3 --udp -p 53 -i u50 10.0.0.100 &
  a2 timeout 30 hping3 --udp -p 53 -i u50 10.0.0.100 &
(-i u50 = 20.000 pps; sesuaikan dengan --pps.)
"""
import time

from scenarios import common

NAME = "udp_flood"
IS_ATTACK = True


def run_phase(hosts, duration_s, pps, outdir, rand_source=False):
    return common.run_attack_phase(hosts, NAME, duration_s, pps, outdir,
                                   rand_source)
