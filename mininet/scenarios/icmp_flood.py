"""Skenario ICMP echo flood ke server utama.

Dijalankan topology.py pada fase serangan; trafik sah latar tetap jalan
(lihat scenarios/common.py). Manual di CLI Mininet setara dengan:
  a1 timeout 30 hping3 --icmp -i u50 10.0.0.100 &
  a2 timeout 30 hping3 --icmp -i u50 10.0.0.100 &
(-i u50 = 20.000 pps; sesuaikan dengan --pps.)
"""
import time

from scenarios import common

NAME = "icmp_flood"
IS_ATTACK = True


def run_phase(hosts, duration_s, pps, outdir, rand_source=False):
    return common.run_attack_phase(hosts, NAME, duration_s, pps, outdir,
                                   rand_source)
