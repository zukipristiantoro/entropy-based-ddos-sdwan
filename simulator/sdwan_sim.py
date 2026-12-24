"""
Simulator SD-WAN berbasis jendela waktu (1 detik) untuk paper
"Entropy-based DDoS detection and mitigation for SD-WAN traffic management".

Model (disederhanakan, didokumentasikan di README.md):
- Topologi: 1 kantor cabang -> HQ/data center lewat 3 link WAN
  (MPLS, broadband, LTE) dengan bandwidth, latensi propagasi, loss dasar,
  dan batas packet-per-second (pps) router per link.
- Antrian per link: model diskrit per jendela. Utilisasi rho =
  max(utilisasi bandwidth, utilisasi pps). Bila rho > 1, kelebihan trafik
  dibuang proporsional (loss = 1 - 1/rho). Latensi antrian memakai
  aproksimasi M/D/1-ish: delay = min(buffer_drain, rho/(1.01-rho)) ms,
  dengan buffer 1000 paket.
- Trafik sah: laju paket ~ Normal(8000, 600) pps, ukuran rata-rata 900 B
  (~57.6 Mbps), alamat IP tujuan mengikuti distribusi Zipf atas 200 IP,
  port tujuan atas 20 port. 30% trafik sah adalah trafik kritis (QoS).
- Flash crowd sah: laju sah x2.2, 60% menuju 1 layanan populer.
- Serangan menuju 1 IP korban lewat link MPLS (rute utama):
  UDP flood (512 B), SYN flood (64 B, membebani pps), ICMP flood (1000 B),
  masing-masing 3 intensitas.
- Deteksi: Shannon entropy IP tujuan per jendela. Dua metode:
  (a) threshold statis H < 4.0 bit;
  (b) adaptif EWMA: alarm bila H < mu - k*sigma, alpha=0.05, k=3,
      mu/sigma diinisialisasi dari 20 jendela normal pertama.
      Baseline TIDAK diperbarui pada jendela alarm (freeze-on-alarm)
      agar sampel anomali tidak mengontaminasi baseline; tanpa ini
      mu/sigma ikut runtuh saat serangan dan alarm berhenti setelah
      ~3 jendela (terlihat pada run awal, lihat README bagian
      "Catatan perubahan desain"). Parameter alpha/k/threshold statis
      tidak diubah.
  Mitigasi dipicu alarm EWMA, aktif mulai jendela berikutnya,
  dengan hold time minimum 10 jendela.
- Mitigasi:
  * rate limiting: trafik ke IP tujuan dominan (mencurigakan) dibatasi
    maksimum setara 10 Mbps di edge. Saat flash crowd (false alarm),
    pembatasan ini ikut menekan trafik sah ke layanan populer.
  * rerouting QoS-aware: trafik kritis (30%) tetap di MPLS,
    trafik biasa dipindah 50% broadband + 20% LTE (dari total sah).
    Trafik serangan tetap menuju korban lewat MPLS.
- Entropy dihitung pada trafik setelah rate limiting di edge,
  sehingga entropy pulih saat mitigasi efektif.

Dataset yang dihasilkan adalah SINTETIK (bukan Mininet/Wireshark).
Semua parameter dipilih a priori (lihat README) sebelum hasil akhir dilihat.
"""

from dataclasses import dataclass, field
import numpy as np

# ---------------------------------------------------------------- parameter
WINDOW_S = 1.0
N_WINDOWS = 120
EVENT_START = 30          # jendela 30..89 = fase event, 90..119 pemulihan
EVENT_END = 90
WARMUP = 20               # jendela normal untuk inisialisasi EWMA

LINKS = {
    # nama: (bandwidth Mbps, propagasi ms, loss dasar, batas pps)
    "mpls":      (100.0, 8.0,  0.0001, 25000.0),
    "broadband": (200.0, 25.0, 0.001,  40000.0),
    "lte":       (50.0,  45.0, 0.005,  12000.0),
}
BUFFER_PKTS = 1000        # untuk buffer_drain latency cap

LEGIT_PPS_MEAN = 8000.0
LEGIT_PPS_SD = 600.0
LEGIT_PKT_BYTES = 900.0
CRITICAL_FRACTION = 0.30
N_DST_IPS = 200
N_DST_PORTS = 20
FLASH_MULTIPLIER = 2.2
FLASH_POPULAR_SHARE = 0.60

# serangan: nama -> (pps per intensitas [low, med, high], ukuran paket byte, port)
ATTACKS = {
    "udp_flood":  ([8000.0, 20000.0, 40000.0], 512.0, 53),
    "syn_flood":  ([15000.0, 40000.0, 80000.0], 64.0, 443),
    "icmp_flood": ([5000.0, 12000.0, 25000.0], 1000.0, 0),
}
INTENSITIES = ["low", "medium", "high"]

STATIC_THRESHOLD = 4.0    # bit
EWMA_ALPHA = 0.05
EWMA_K = 3.0
MITIGATION_HOLD = 10      # jendela
RATE_LIMIT_MBPS = 10.0    # cap trafik mencurigakan

CONDITIONS = ["none", "rate_limit", "reroute", "combined"]
SCENARIOS = (["normal", "flash_crowd"] +
             [f"{a}_{i}" for a in ATTACKS for i in INTENSITIES])


def _zipf_probs(n, exponent=0.8, shift=5.0):
    w = 1.0 / (np.arange(n) + shift) ** exponent
    return w / w.sum()


LEGIT_IP_PROBS = _zipf_probs(N_DST_IPS)
LEGIT_PORT_PROBS = _zipf_probs(N_DST_PORTS, exponent=1.0, shift=2.0)


def shannon_entropy_bits(counts):
    p = counts[counts > 0] / counts.sum()
    return float(-(p * np.log2(p)).sum())


@dataclass
class EWMADetector:
    alpha: float = EWMA_ALPHA
    k: float = EWMA_K
    mu: float = None
    var: float = None

    def threshold(self):
        if self.mu is None:
            return -np.inf
        return self.mu - self.k * np.sqrt(max(self.var, 1e-9))

    def update(self, h):
        if self.mu is None:
            self.mu, self.var = h, 0.01
            return
        delta = h - self.mu
        self.mu += self.alpha * delta
        self.var = (1 - self.alpha) * (self.var + self.alpha * delta ** 2)


def _link_performance(offered_mbps, offered_pps, link):
    """Return (loss_fraction, latency_ms) untuk satu link satu jendela."""
    bw, prop_ms, base_loss, pps_cap = link
    rho = max(offered_mbps / bw, offered_pps / pps_cap)
    excess_loss = max(0.0, 1.0 - 1.0 / rho) if rho > 1.0 else 0.0
    loss = min(1.0, base_loss + excess_loss)
    buffer_drain_ms = BUFFER_PKTS * LEGIT_PKT_BYTES * 8 / (bw * 1e6) * 1000
    if rho >= 1.0:
        queue_ms = buffer_drain_ms
    else:
        queue_ms = min(buffer_drain_ms, 1.0 * rho / (1.01 - rho))
    return loss, prop_ms + queue_ms, rho


def run_simulation(scenario, condition, seed):
    """Jalankan satu run; return list of dict per jendela."""
    rng = np.random.default_rng(seed)
    detector = EWMADetector()
    warmup_entropies = []
    mitigation_until = -1     # jendela terakhir mitigasi aktif
    rows = []

    is_attack = any(scenario.startswith(a) for a in ATTACKS)
    if is_attack:
        attack_name = "_".join(scenario.split("_")[:2])
        intensity = scenario.split("_")[2]
        pps_list, atk_bytes, _ = ATTACKS[attack_name]
        atk_pps_mean = pps_list[INTENSITIES.index(intensity)]
    label_event = ("flash_crowd" if scenario == "flash_crowd"
                   else "_".join(scenario.split("_")[:2]) if is_attack
                   else "normal")

    for t in range(N_WINDOWS):
        in_event = EVENT_START <= t < EVENT_END
        label = label_event if in_event else "normal"

        # ---- trafik sah yang ditawarkan
        legit_pps = max(0.0, rng.normal(LEGIT_PPS_MEAN, LEGIT_PPS_SD))
        if in_event and scenario == "flash_crowd":
            legit_pps *= FLASH_MULTIPLIER
        legit_mbps = legit_pps * LEGIT_PKT_BYTES * 8 / 1e6

        # ---- trafik serangan yang ditawarkan
        atk_pps = 0.0
        atk_mbps = 0.0
        if in_event and is_attack:
            atk_pps = max(0.0, rng.normal(atk_pps_mean, 0.05 * atk_pps_mean))
            atk_mbps = atk_pps * atk_bytes * 8 / 1e6

        mitigation_active = t <= mitigation_until and condition != "none"

        # ---- rate limiting di edge (sebelum entropy & antrian)
        # Trafik mencurigakan = serangan ke korban; saat flash crowd,
        # trafik sah ke layanan populer yang ikut terbatasi.
        legit_delivered_offer_mbps = legit_mbps   # setelah rate limit
        legit_offer_pps = legit_pps
        atk_offer_mbps, atk_offer_pps = atk_mbps, atk_pps
        rate_limit_loss_mbps = 0.0
        if mitigation_active and condition in ("rate_limit", "combined"):
            if is_attack and in_event:
                if atk_offer_mbps > RATE_LIMIT_MBPS:
                    scale = RATE_LIMIT_MBPS / atk_offer_mbps
                    atk_offer_mbps *= scale
                    atk_offer_pps *= scale
            elif scenario == "flash_crowd" and in_event:
                popular_mbps = FLASH_POPULAR_SHARE * legit_mbps
                if popular_mbps > RATE_LIMIT_MBPS:
                    rate_limit_loss_mbps = popular_mbps - RATE_LIMIT_MBPS
                    legit_delivered_offer_mbps -= rate_limit_loss_mbps
                    legit_offer_pps *= legit_delivered_offer_mbps / legit_mbps

        # ---- distribusi IP/port tujuan (setelah rate limiting) -> entropy
        n_legit_pkts = int(round(legit_offer_pps))
        ip_probs = LEGIT_IP_PROBS.copy()
        if in_event and scenario == "flash_crowd":
            ip_probs = (1 - FLASH_POPULAR_SHARE) * ip_probs
            ip_probs[0] += FLASH_POPULAR_SHARE
        ip_counts = rng.multinomial(n_legit_pkts, ip_probs).astype(float)
        port_counts = rng.multinomial(n_legit_pkts, LEGIT_PORT_PROBS).astype(float)
        if in_event and is_attack:
            ip_counts[0] += atk_offer_pps          # korban = IP indeks 0
            port_counts[0] += atk_offer_pps        # port serangan dominan
        h_ip = shannon_entropy_bits(ip_counts)
        h_port = shannon_entropy_bits(port_counts)

        # ---- deteksi
        if t < WARMUP:
            warmup_entropies.append(h_ip)
            if t == WARMUP - 1:
                detector.mu = float(np.mean(warmup_entropies))
                detector.var = float(np.var(warmup_entropies) + 1e-4)
            ewma_thr = detector.threshold()
            alarm_ewma = False
        else:
            ewma_thr = detector.threshold()
            alarm_ewma = h_ip < ewma_thr
            if not alarm_ewma:      # freeze-on-alarm: jangan pelajari anomali
                detector.update(h_ip)
        alarm_static = h_ip < STATIC_THRESHOLD

        # mitigasi dipicu alarm EWMA, aktif mulai jendela berikutnya
        if alarm_ewma and condition != "none":
            mitigation_until = max(mitigation_until, t + 1 + MITIGATION_HOLD - 1)

        # ---- distribusi trafik sah ke link
        if mitigation_active and condition in ("reroute", "combined"):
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
            "seed": seed,
            "scenario": scenario,
            "condition": condition,
            "window": t,
            "phase": ("warmup" if t < EVENT_START else
                      "event" if in_event else "recovery"),
            "label": label,
            "entropy_dst_ip": h_ip,
            "entropy_dst_port": h_port,
            "ewma_threshold": ewma_thr if np.isfinite(ewma_thr) else np.nan,
            "static_threshold": STATIC_THRESHOLD,
            "alarm_ewma": bool(alarm_ewma),
            "alarm_static": bool(alarm_static),
            "mitigation_active": bool(mitigation_active),
            "legit_offered_mbps": legit_mbps,
            "attack_offered_mbps": atk_mbps,
            "packet_rate_pps": legit_offer_pps + atk_offer_pps,
            "byte_rate_mbps": legit_delivered_offer_mbps + atk_offer_mbps,
            "legit_throughput_mbps": legit_throughput_mbps,
            "legit_packet_loss_pct": legit_loss_pct,
            "legit_latency_ms": legit_latency_ms,
        })
    return rows
