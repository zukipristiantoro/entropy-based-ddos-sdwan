"""Skenario normal: hanya trafik sah latar, tanpa serangan/flash crowd.

Fase "serangan" di sini sekadar menunggu selama durasi fase agar total
durasi run sama dengan skenario lain (perbandingan adil + ukur FP).
"""
import time

NAME = "normal"
IS_ATTACK = False


def run_phase(hosts, duration_s, pps, outdir, rand_source=False):
    start = time.time()
    time.sleep(duration_s)
    return {"attack_start": start, "attack_stop": time.time(),
            "attack_pps_per_attacker": 0, "rand_source": False}
