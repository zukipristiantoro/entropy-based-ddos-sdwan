"""
Uji detektor entropy port untuk paper SDWAN_RESTI (addendum 24 Des 2026).

Latar: detektor lama (entropy IP tujuan saja, EWMA) alarm 100% saat flash
crowd sah, dan mitigasi gabungan yang terpicu false alarm itu merugikan
(loss sah 51,65% vs 20,54% tanpa mitigasi). Dataset lama menunjukkan
entropy port tujuan tetap normal saat flash crowd (~3,93 bit) tetapi
runtuh saat serangan (0,68-2,99 bit). Modul ini menguji entropy port
sebagai detektor, dengan perhatian khusus pada ICMP:

ARTEFAK SIMULATOR LAMA (dinyatakan terbuka): di sdwan_sim.py, paket
serangan SEMUA jenis dimasukkan ke bin port 0
(port_counts[0] += atk_offer_pps), termasuk ICMP. Padahal ICMP tidak
memiliki port. Jadi entropy port tercatat untuk skenario ICMP
(1,50-2,99 bit) adalah artefak pemodelan, bukan sifat trafik ICMP nyata.
Di modul ini dihitung dua versi:
  - h_port_all : seperti simulator lama (ICMP di bin port 0) -> "naif".
  - h_port_l4  : entropy port hanya dari trafik TCP/UDP (paket ICMP
                 dikeluarkan dari distribusi port) -> "jujur". Untuk
                 UDP/SYN flood keduanya sama; untuk ICMP flood
                 h_port_l4 tetap ~normal karena trafik sah tidak berubah.
Konsekuensinya detektor port/AND yang jujur akan MELEWATKAN ICMP flood.
Fallback jujur yang diuji: fraksi paket ICMP (icmp_share), fitur yang
teramati di edge router dari field protokol IP. Ambang icmp_share > 10%
dipilih a priori (ICMP normalnya fraksi kecil trafik; sensitivitas
1/5/10/20% dilaporkan terpisah). Keterbatasan: generator trafik sah
simulator ini tidak mengandung ICMP sama sekali (baseline share = 0),
sehingga separasi icmp_share di sini adalah batas atas optimistis;
validasi Mininet/CIC-DDoS2019 tetap diperlukan.

Kalibrasi threshold: HANYA dari trafik normal. EWMA alpha=0,05, k=3
(sama seperti detektor lama, dipilih a priori; sensitivitas k=2..5
dilaporkan terpisah, tanpa tuning pada label serangan/flash crowd).
Mu/var diinisialisasi dari 20 jendela warmup normal pertama tiap run;
tiap detektor fitur freeze-on-alarm terhadap alarm fiturnya sendiri.

Replikasi: urutan panggilan RNG dipertahankan persis seperti
sdwan_sim.run_simulation, sehingga kebijakan none/old_combined/
old_reroute menghasilkan angka yang sama dengan summary_tables.csv lama
(divalidasi di run_port_entropy.py). Hasil lama tidak diubah.

Kebijakan mitigasi yang diuji (hold 10 jendela, aktif mulai jendela
berikutnya, sama seperti lama):
  none               : tanpa mitigasi.
  old_combined       : alarm EWMA IP -> rate limiting + rerouting (lama).
  old_reroute        : alarm EWMA IP -> rerouting saja (lama).
  and_combined       : alarm IP AND port_l4 -> rate limiting + rerouting.
  two_stage_portonly : waspada IP -> rerouting; konfirmasi port_l4 ->
                       rate limiting + rerouting (ICMP tidak terkonfirmasi).
  two_stage          : waspada IP -> rerouting; konfirmasi
                       (port_l4 OR icmp_share > 10%) ->
                       rate limiting + rerouting.
"""

import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "simulator"))
from sdwan_sim import (  # noqa: E402
    ATTACKS, CRITICAL_FRACTION, EVENT_END, EVENT_START, EWMA_ALPHA, EWMA_K,
    FLASH_MULTIPLIER, FLASH_POPULAR_SHARE, INTENSITIES, LEGIT_IP_PROBS,
    LEGIT_PKT_BYTES, LEGIT_PORT_PROBS, LEGIT_PPS_MEAN, LEGIT_PPS_SD, LINKS,
    MITIGATION_HOLD, N_WINDOWS, RATE_LIMIT_MBPS, STATIC_THRESHOLD, WARMUP,
    EWMADetector, _link_performance, shannon_entropy_bits,
)

ICMP_SHARE_THRESHOLD = 0.10   # a priori; sensitivitas dilaporkan terpisah
POLICIES = ["none", "old_combined", "old_reroute", "and_combined",
            "two_stage_portonly", "two_stage"]


class FeatureEWMA:
    """EWMA satu fitur: inisialisasi dari warmup, freeze-on-own-alarm."""

    def __init__(self, alpha=EWMA_ALPHA, k=EWMA_K):
        self.det = EWMADetector(alpha=alpha, k=k)
        self.warmup = []

    def step(self, t, h):
        """Return (alarm, threshold) untuk jendela t dengan nilai fitur h."""
        if t < WARMUP:
            self.warmup.append(h)
            if t == WARMUP - 1:
                self.det.mu = float(np.mean(self.warmup))
                self.det.var = float(np.var(self.warmup) + 1e-4)
            return False, self.det.threshold()
        thr = self.det.threshold()
        alarm = h < thr
        if not alarm:
            self.det.update(h)
        return alarm, thr


def run_policy(scenario, policy, seed, k=EWMA_K,
               icmp_share_thr=ICMP_SHARE_THRESHOLD):
    """Satu run simulator dengan kebijakan mitigasi tertentu.

    Mengembalikan list dict per jendela, termasuk h_ip, h_port_all,
    h_port_l4, icmp_share, alarm per fitur, dan metrik trafik sah.
    """
    rng = np.random.default_rng(seed)
    det_ip = FeatureEWMA(k=k)
    det_port_all = FeatureEWMA(k=k)
    det_port_l4 = FeatureEWMA(k=k)
    reroute_until = -1
    ratelimit_until = -1
    rows = []

    is_attack = any(scenario.startswith(a) for a in ATTACKS)
    attack_name = None
    if is_attack:
        attack_name = "_".join(scenario.split("_")[:2])
        intensity = scenario.split("_")[2]
        pps_list, atk_bytes, _ = ATTACKS[attack_name]
        atk_pps_mean = pps_list[INTENSITIES.index(intensity)]
    label_event = ("flash_crowd" if scenario == "flash_crowd"
                   else attack_name if is_attack else "normal")

    for t in range(N_WINDOWS):
        in_event = EVENT_START <= t < EVENT_END
        label = label_event if in_event else "normal"

        legit_pps = max(0.0, rng.normal(LEGIT_PPS_MEAN, LEGIT_PPS_SD))
        if in_event and scenario == "flash_crowd":
            legit_pps *= FLASH_MULTIPLIER
        legit_mbps = legit_pps * LEGIT_PKT_BYTES * 8 / 1e6

        atk_pps = 0.0
        atk_mbps = 0.0
        if in_event and is_attack:
            atk_pps = max(0.0, rng.normal(atk_pps_mean, 0.05 * atk_pps_mean))
            atk_mbps = atk_pps * atk_bytes * 8 / 1e6

        ratelimit_active = t <= ratelimit_until and policy != "none"
        reroute_active = t <= reroute_until and policy != "none"

        # ---- rate limiting di edge (identik simulator lama)
        legit_delivered_offer_mbps = legit_mbps
        legit_offer_pps = legit_pps
        atk_offer_mbps, atk_offer_pps = atk_mbps, atk_pps
        if ratelimit_active:
            if is_attack and in_event:
                if atk_offer_mbps > RATE_LIMIT_MBPS:
                    scale = RATE_LIMIT_MBPS / atk_offer_mbps
                    atk_offer_mbps *= scale
                    atk_offer_pps *= scale
            elif scenario == "flash_crowd" and in_event:
                popular_mbps = FLASH_POPULAR_SHARE * legit_mbps
                if popular_mbps > RATE_LIMIT_MBPS:
                    legit_delivered_offer_mbps -= popular_mbps - RATE_LIMIT_MBPS
                    legit_offer_pps *= legit_delivered_offer_mbps / legit_mbps

        # ---- distribusi IP/port tujuan -> entropy (RNG sama seperti lama)
        n_legit_pkts = int(round(legit_offer_pps))
        ip_probs = LEGIT_IP_PROBS.copy()
        if in_event and scenario == "flash_crowd":
            ip_probs = (1 - FLASH_POPULAR_SHARE) * ip_probs
            ip_probs[0] += FLASH_POPULAR_SHARE
        ip_counts = rng.multinomial(n_legit_pkts, ip_probs).astype(float)
        port_counts = rng.multinomial(n_legit_pkts, LEGIT_PORT_PROBS).astype(float)
        if in_event and is_attack:
            ip_counts[0] += atk_offer_pps
            port_counts[0] += atk_offer_pps        # versi lama ("all")
        h_ip = shannon_entropy_bits(ip_counts)
        h_port_all = shannon_entropy_bits(port_counts)
        # versi jujur: ICMP tidak punya port -> keluarkan dari distribusi port
        if in_event and attack_name == "icmp_flood":
            port_counts_l4 = port_counts.copy()
            port_counts_l4[0] -= atk_offer_pps
            h_port_l4 = shannon_entropy_bits(port_counts_l4)
        else:
            h_port_l4 = h_port_all
        # fraksi paket ICMP teramati di edge (setelah rate limiting,
        # konsisten dengan entropy yang dihitung pasca-rate-limit)
        total_pps = legit_offer_pps + atk_offer_pps
        icmp_share = (atk_offer_pps / total_pps
                      if (in_event and attack_name == "icmp_flood"
                          and total_pps > 0) else 0.0)

        # ---- deteksi per fitur
        alarm_ip, thr_ip = det_ip.step(t, h_ip)
        alarm_port_all, thr_port_all = det_port_all.step(t, h_port_all)
        alarm_port_l4, thr_port_l4 = det_port_l4.step(t, h_port_l4)
        alarm_icmp_share = icmp_share > icmp_share_thr
        confirm_portonly = alarm_ip and alarm_port_l4
        confirm = alarm_ip and (alarm_port_l4 or alarm_icmp_share)

        # ---- pemicu mitigasi per kebijakan (aktif jendela berikutnya)
        if policy == "old_combined" and alarm_ip:
            reroute_until = max(reroute_until, t + MITIGATION_HOLD)
            ratelimit_until = max(ratelimit_until, t + MITIGATION_HOLD)
        elif policy == "old_reroute" and alarm_ip:
            reroute_until = max(reroute_until, t + MITIGATION_HOLD)
        elif policy == "and_combined" and confirm_portonly:
            reroute_until = max(reroute_until, t + MITIGATION_HOLD)
            ratelimit_until = max(ratelimit_until, t + MITIGATION_HOLD)
        elif policy in ("two_stage", "two_stage_portonly"):
            if alarm_ip:                       # waspada -> rerouting
                reroute_until = max(reroute_until, t + MITIGATION_HOLD)
            conf = confirm if policy == "two_stage" else confirm_portonly
            if conf:                           # terkonfirmasi -> rate limit
                ratelimit_until = max(ratelimit_until, t + MITIGATION_HOLD)
                reroute_until = max(reroute_until, t + MITIGATION_HOLD)

        # ---- distribusi trafik sah ke link (identik simulator lama)
        if reroute_active:
            shares = {"mpls": CRITICAL_FRACTION, "broadband": 0.50, "lte": 0.20}
        else:
            shares = {"mpls": 1.0, "broadband": 0.0, "lte": 0.0}
        legit_throughput_mbps = 0.0
        legit_latency_weighted = 0.0
        for link_name, share in shares.items():
            if share == 0:
                continue
            l_mbps = share * legit_delivered_offer_mbps
            l_pps = share * legit_offer_pps
            extra_mbps = atk_offer_mbps if link_name == "mpls" else 0.0
            extra_pps = atk_offer_pps if link_name == "mpls" else 0.0
            loss, latency, _ = _link_performance(
                l_mbps + extra_mbps, l_pps + extra_pps, LINKS[link_name])
            delivered = l_mbps * (1 - loss)
            legit_throughput_mbps += delivered
            legit_latency_weighted += delivered * latency
        legit_latency_ms = (legit_latency_weighted / legit_throughput_mbps
                            if legit_throughput_mbps > 0 else np.nan)
        legit_loss_pct = (100.0 * (1 - legit_throughput_mbps / legit_mbps)
                          if legit_mbps > 0 else 0.0)

        rows.append({
            "seed": seed, "scenario": scenario, "policy": policy,
            "window": t,
            "phase": ("warmup" if t < EVENT_START else
                      "event" if in_event else "recovery"),
            "label": label,
            "entropy_dst_ip": h_ip,
            "entropy_dst_port_all": h_port_all,
            "entropy_dst_port_l4": h_port_l4,
            "icmp_share": icmp_share,
            "thr_ip": thr_ip, "thr_port_all": thr_port_all,
            "thr_port_l4": thr_port_l4,
            "alarm_ip": bool(alarm_ip),
            "alarm_port_all": bool(alarm_port_all),
            "alarm_port_l4": bool(alarm_port_l4),
            "alarm_icmp_share": bool(alarm_icmp_share),
            "alarm_static_ip": bool(h_ip < STATIC_THRESHOLD),
            "reroute_active": bool(reroute_active),
            "ratelimit_active": bool(ratelimit_active),
            "legit_throughput_mbps": legit_throughput_mbps,
            "legit_packet_loss_pct": legit_loss_pct,
            "legit_latency_ms": legit_latency_ms,
        })
    return rows


# Varian detektor untuk evaluasi offline pada run policy="none"
# (entropy tidak terpengaruh mitigasi). Nilai = fungsi baris -> alarm.
DETECTOR_VARIANTS = {
    "ip_only":            lambda r: r["alarm_ip"],
    "static_ip":          lambda r: r["alarm_static_ip"],
    "port_only_naive":    lambda r: r["alarm_port_all"],
    "port_only_honest":   lambda r: r["alarm_port_l4"],
    "and_naive":          lambda r: r["alarm_ip"] and r["alarm_port_all"],
    "and_honest":         lambda r: r["alarm_ip"] and r["alarm_port_l4"],
    "or_naive":           lambda r: r["alarm_ip"] or r["alarm_port_all"],
    "or_honest":          lambda r: r["alarm_ip"] or r["alarm_port_l4"],
    "two_stage_confirm":  lambda r: r["alarm_ip"] and
                                    (r["alarm_port_l4"] or r["alarm_icmp_share"]),
}
