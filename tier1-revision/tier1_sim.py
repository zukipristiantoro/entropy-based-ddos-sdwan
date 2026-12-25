"""
Eksperimen Tingkat 1 (revisi mayor) paper SDWAN_RESTI, 25 Des 2026.

Empat pertanyaan validitas dari review eksternal:
1. Varian NON-ORACLE: mitigasi tanpa label ground-truth. Simulator lama
   (oracle) me-reroute hanya agregat sah dan me-rate-limit hanya agregat
   serangan, pemisahan yang tidak tersedia operasional. Di sini, saat
   alert, SELURUH trafik menuju destinasi dominan (sah + serangan, tidak
   terpisah) di-reroute dengan share QoS yang sama (30% MPLS / 50%
   broadband / 20% LTE); trafik sah ke destinasi lain tetap di MPLS.
   Saat terkonfirmasi, rate cap 10 Mbps diterapkan ke agregat total
   menuju destinasi dominan; pembagian cap antara sah dan serangan
   PROPORSIONAL terhadap offered Mbps masing-masing (asumsi antrean
   FIFO agregat tanpa prioritas kelas), sehingga trafik sah ke korban
   ikut ter-cap dengan faktor skala yang sama.
2. Flash crowd SATU PORT: 60% trafik sah flash menuju satu IP populer
   DAN satu port layanan (entropy port runtuh seperti serangan).
3. ICMP SAH: baseline fraksi paket sah berprotokol ICMP
   (0/1/5/15%, dipilih a priori) pada normal/flash/serangan ICMP.
   Paket ICMP sah dikeluarkan dari distribusi port (jujur, tanpa port),
   ukuran paket dan laju agregat sah tidak berubah (hanya label
   protokol), destinasi mengikuti distribusi IP sah yang sama.
4. Analog konfirmasi flow-level CIC: modul terpisah cic_flow_confirm.py.

Mode "oracle" mereplikasi persis logika port_entropy_sim.run_policy
untuk skenario standar (legit_icmp_share=0, flash multi-port), termasuk
urutan panggilan RNG, sehingga angka lama terreplikasi sebagai sanity
check. Mode "nonoracle" memakai urutan RNG yang sama; fraksi trafik sah
ke destinasi dominan memakai nilai harapan distribusi generator
(serangan/normal: LEGIT_IP_PROBS[0]=3,57%; flash crowd: 61,43%),
bukan realisasi multinomial per jendela, agar akuntansi agregat konsisten.
Destinasi dominan diasumsikan teridentifikasi sebagai IP tujuan
terbanyak teramati (dapat diamati di edge); yang dihilangkan dari
oracle hanyalah pemisahan sah-vs-serangan di dalam agregat itu.

Detektor tidak berubah: alert = entropy dst-IP < EWMA(mu-3 sigma,
alpha=0,05, freeze-on-alarm, inisialisasi 20 jendela warmup);
konfirmasi = alert AND (entropy port TCP/UDP runtuh dengan aturan
EWMA sama OR icmp_share > 10%). Entropy dihitung pasca-rate-limit,
konsisten dengan simulator lama. Mitigasi aktif jendela berikutnya,
hold 10 jendela.
"""

import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "simulator"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "port-entropy"))
from sdwan_sim import (  # noqa: E402
    ATTACKS, CRITICAL_FRACTION, EVENT_END, EVENT_START, FLASH_MULTIPLIER,
    FLASH_POPULAR_SHARE, INTENSITIES, LEGIT_IP_PROBS, LEGIT_PKT_BYTES,
    LEGIT_PORT_PROBS, LEGIT_PPS_MEAN, LEGIT_PPS_SD, LINKS, MITIGATION_HOLD,
    N_WINDOWS, RATE_LIMIT_MBPS, WARMUP, _link_performance,
    shannon_entropy_bits,
)
from port_entropy_sim import FeatureEWMA, ICMP_SHARE_THRESHOLD  # noqa: E402

POLICIES = ["none", "reroute_only", "two_stage"]
MODES = ["oracle", "nonoracle"]
SHARES = {"mpls": CRITICAL_FRACTION, "broadband": 0.50, "lte": 0.20}


def _flash_ip_probs():
    p = (1 - FLASH_POPULAR_SHARE) * LEGIT_IP_PROBS.copy()
    p[0] += FLASH_POPULAR_SHARE
    return p


def run_tier1(scenario, policy, mode, seed, legit_icmp_share=0.0,
              flash_single_port=False):
    """Satu run 120 jendela. scenario: normal/flash_crowd/<atk>_<intensitas>."""
    assert policy in POLICIES and mode in MODES
    rng = np.random.default_rng(seed)
    det_ip = FeatureEWMA()
    det_port = FeatureEWMA()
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

    for t in range(N_WINDOWS):
        in_event = EVENT_START <= t < EVENT_END
        is_flash = in_event and scenario == "flash_crowd"

        legit_pps = max(0.0, rng.normal(LEGIT_PPS_MEAN, LEGIT_PPS_SD))
        if is_flash:
            legit_pps *= FLASH_MULTIPLIER
        legit_mbps = legit_pps * LEGIT_PKT_BYTES * 8 / 1e6

        atk_pps = atk_mbps = 0.0
        if in_event and is_attack:
            atk_pps = max(0.0, rng.normal(atk_pps_mean, 0.05 * atk_pps_mean))
            atk_mbps = atk_pps * atk_bytes * 8 / 1e6

        ratelimit_active = t <= ratelimit_until and policy == "two_stage"
        reroute_active = t <= reroute_until and policy != "none"

        # fraksi sah menuju destinasi dominan (nilai harapan generator)
        if is_flash:
            f_dom = _flash_ip_probs()[0]
        else:
            f_dom = LEGIT_IP_PROBS[0]
        legit_dom_mbps, legit_dom_pps = f_dom * legit_mbps, f_dom * legit_pps
        legit_rest_mbps = legit_mbps - legit_dom_mbps
        legit_rest_pps = legit_pps - legit_dom_pps

        # ---------------- rate limiting di edge ----------------
        atk_after_mbps, atk_after_pps = atk_mbps, atk_pps
        legit_dom_after_mbps, legit_dom_after_pps = legit_dom_mbps, legit_dom_pps
        # untuk mode oracle: agregat sah total pasca-cap (logika lama)
        legit_offer_mbps, legit_offer_pps = legit_mbps, legit_pps
        if ratelimit_active:
            if mode == "oracle":
                if is_attack and in_event:
                    if atk_after_mbps > RATE_LIMIT_MBPS:
                        s = RATE_LIMIT_MBPS / atk_after_mbps
                        atk_after_mbps *= s
                        atk_after_pps *= s
                elif is_flash:
                    popular = FLASH_POPULAR_SHARE * legit_mbps
                    if popular > RATE_LIMIT_MBPS:
                        legit_offer_mbps -= popular - RATE_LIMIT_MBPS
                        legit_offer_pps *= legit_offer_mbps / legit_mbps
            else:  # nonoracle: cap agregat destinasi dominan, proporsional
                agg = legit_dom_mbps + atk_mbps
                if agg > RATE_LIMIT_MBPS:
                    s = RATE_LIMIT_MBPS / agg
                    legit_dom_after_mbps *= s
                    legit_dom_after_pps *= s
                    atk_after_mbps *= s
                    atk_after_pps *= s
        if mode == "nonoracle":
            legit_offer_mbps = legit_rest_mbps + legit_dom_after_mbps
            legit_offer_pps = legit_rest_pps + legit_dom_after_pps

        # ---------------- entropy pasca-rate-limit ----------------
        if mode == "oracle":
            ip_probs = _flash_ip_probs() if is_flash else LEGIT_IP_PROBS.copy()
        else:
            # distribusi IP sah pasca-cap: bin dominan = sisa sah ke korban,
            # bin lain proporsi aslinya (renormalisasi eksak tanpa cap)
            base = _flash_ip_probs() if is_flash else LEGIT_IP_PROBS.copy()
            ip_probs = np.empty_like(base)
            dom_share = (legit_dom_after_pps / legit_offer_pps
                         if legit_offer_pps > 0 else 0.0)
            ip_probs[0] = dom_share
            ip_probs[1:] = (1 - dom_share) * base[1:] / base[1:].sum()
        n_legit = int(round(legit_offer_pps))
        ip_counts = rng.multinomial(n_legit, ip_probs).astype(float)
        # port: hanya TCP/UDP sah; flash satu port -> porsi populer ke bin 0
        n_legit_l4 = int(round(legit_offer_pps * (1 - legit_icmp_share)))
        if is_flash and flash_single_port:
            if mode == "oracle":
                # porsi populer dari trafik sah pasca-cap (cap memotong
                # tepat porsi populer itu)
                pop_after = max(0.0, legit_offer_mbps
                                - (1 - FLASH_POPULAR_SHARE) * legit_mbps)
                pop_frac = pop_after / legit_offer_mbps if legit_offer_mbps else 0
            else:
                pop_frac = (legit_dom_after_pps / legit_offer_pps
                            if legit_offer_pps else 0)
            port_probs = (1 - pop_frac) * LEGIT_PORT_PROBS.copy()
            port_probs[0] += pop_frac
        else:
            port_probs = LEGIT_PORT_PROBS.copy()
        port_counts = rng.multinomial(n_legit_l4, port_probs).astype(float)
        if in_event and is_attack:
            ip_counts[0] += atk_after_pps
            if attack_name != "icmp_flood":   # jujur: ICMP tanpa port
                port_counts[0] += atk_after_pps
        h_ip = shannon_entropy_bits(ip_counts)
        h_port = shannon_entropy_bits(port_counts)

        total_pps = legit_offer_pps + atk_after_pps
        icmp_pps = legit_icmp_share * legit_offer_pps
        if in_event and attack_name == "icmp_flood":
            icmp_pps += atk_after_pps
        icmp_share = icmp_pps / total_pps if total_pps > 0 else 0.0

        # ---------------- deteksi & pemicu ----------------
        alarm_ip, thr_ip = det_ip.step(t, h_ip)
        alarm_port, thr_port = det_port.step(t, h_port)
        alarm_icmp = icmp_share > ICMP_SHARE_THRESHOLD
        confirm = alarm_ip and (alarm_port or alarm_icmp)
        if policy == "reroute_only" and alarm_ip:
            reroute_until = max(reroute_until, t + MITIGATION_HOLD)
        elif policy == "two_stage":
            if alarm_ip:
                reroute_until = max(reroute_until, t + MITIGATION_HOLD)
            if confirm:
                ratelimit_until = max(ratelimit_until, t + MITIGATION_HOLD)
                reroute_until = max(reroute_until, t + MITIGATION_HOLD)

        # ---------------- distribusi ke link & metrik sah ----------------
        # komponen: (legit_mbps, legit_pps, total_mbps, total_pps, link)
        comps = []
        if mode == "oracle":
            shares = SHARES if reroute_active else {"mpls": 1.0}
            for link, share in shares.items():
                extra_m = atk_after_mbps if link == "mpls" else 0.0
                extra_p = atk_after_pps if link == "mpls" else 0.0
                comps.append((share * legit_offer_mbps,
                              share * legit_offer_pps,
                              share * legit_offer_mbps + extra_m,
                              share * legit_offer_pps + extra_p, link))
        else:
            if reroute_active:
                # sah non-dominan tetap MPLS; agregat dominan di-split
                dom_m = legit_dom_after_mbps + atk_after_mbps
                dom_p = legit_dom_after_pps + atk_after_pps
                for link, share in SHARES.items():
                    rest_m = legit_rest_mbps if link == "mpls" else 0.0
                    rest_p = legit_rest_pps if link == "mpls" else 0.0
                    comps.append((rest_m + share * legit_dom_after_mbps,
                                  rest_p + share * legit_dom_after_pps,
                                  rest_m + share * dom_m,
                                  rest_p + share * dom_p, link))
            else:
                comps.append((legit_offer_mbps, legit_offer_pps,
                              legit_offer_mbps + atk_after_mbps,
                              legit_offer_pps + atk_after_pps, "mpls"))
        thr_mbps = 0.0
        lat_weighted = 0.0
        for l_m, l_p, tot_m, tot_p, link in comps:
            loss, latency, _ = _link_performance(tot_m, tot_p, LINKS[link])
            delivered = l_m * (1 - loss)
            thr_mbps += delivered
            lat_weighted += delivered * latency
        latency_ms = lat_weighted / thr_mbps if thr_mbps > 0 else np.nan
        loss_pct = 100.0 * (1 - thr_mbps / legit_mbps) if legit_mbps else 0.0

        rows.append({
            "seed": seed, "scenario": scenario, "policy": policy,
            "mode": mode, "legit_icmp_share": legit_icmp_share,
            "flash_single_port": flash_single_port, "window": t,
            "phase": ("warmup" if t < EVENT_START else
                      "event" if in_event else "recovery"),
            "entropy_dst_ip": h_ip, "entropy_dst_port_l4": h_port,
            "icmp_share": icmp_share,
            "alarm_ip": bool(alarm_ip), "alarm_port": bool(alarm_port),
            "alarm_icmp_share": bool(alarm_icmp), "confirm": bool(confirm),
            "reroute_active": bool(reroute_active),
            "ratelimit_active": bool(ratelimit_active),
            "legit_throughput_mbps": thr_mbps,
            "legit_packet_loss_pct": loss_pct,
            "legit_latency_ms": latency_ms,
        })
    return rows
