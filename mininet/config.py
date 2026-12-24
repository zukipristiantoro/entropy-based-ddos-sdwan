"""Konfigurasi terpusat paket eksperimen Mininet SD-WAN DDoS.

Semua parameter penting (alamat IP, port switch, karakteristik link WAN,
ambang detektor, rate serangan, rate limit) didefinisikan di sini agar
topology.py, detector.py, mitigation.py, dan skenario memakai nilai yang
sama. Ubah di satu tempat ini saja.
"""

# --------------------------------------------------------------------------
# Host dan alamat IP (subnet privat khusus topologi Mininet lokal)
# --------------------------------------------------------------------------
SUBNET_PREFIX = "10.0.0."          # validasi keamanan: target harus di sini

CLIENTS = {                        # host sah di cabang (branch)
    "c1": "10.0.0.11",             # trafik kritis (QoS-aware: prioritas)
    "c2": "10.0.0.12",             # trafik bulk
    "c3": "10.0.0.13",             # trafik bulk
}
CRITICAL_CLIENTS = ["c1"]          # tetap di link terbaik saat rerouting
ATTACKERS = {
    "a1": "10.0.0.21",
    "a2": "10.0.0.22",
}
SERVERS = {                        # host di HQ
    "srv":  "10.0.0.100",          # server utama = target serangan
    "srv2": "10.0.0.101",          # server latar (agar distribusi dst IP
    "srv3": "10.0.0.102",          #   normal tidak terkonsentrasi 1 IP)
}
TARGET_IP = SERVERS["srv"]
ALL_HOSTS = {**CLIENTS, **ATTACKERS, **SERVERS}
NETMASK = "/24"

# --------------------------------------------------------------------------
# Switch dan penomoran port (eksplisit agar flow rule deterministik)
#   s1 = SD-WAN edge cabang, s2 = SD-WAN edge HQ
# --------------------------------------------------------------------------
SW_BRANCH = "s1"
SW_HQ = "s2"

# Port host pada s1 / s2
PORTS_S1 = {"c1": 1, "c2": 2, "c3": 3, "a1": 4, "a2": 5}
PORTS_S2 = {"srv": 1, "srv2": 2, "srv3": 3}

# Tiga jalur WAN paralel s1 <-> s2.
# CATATAN PENYESUAIAN TERHADAP NASKAH: naskah asli menyebut link
# 100 Mbps-1 Gbps. Di Mininet pada laptop/VPS, TCLink 1 Gbps tidak
# realistis (bottleneck CPU host, bukan link). Karena itu kapasitas
# diskalakan turun dengan rasio antar-link dipertahankan:
#   WAN1 (MPLS)      100 Mbps /  5 ms / loss 0%
#   WAN2 (broadband)  50 Mbps / 20 ms / loss 0.1%
#   WAN3 (LTE)        20 Mbps / 40 ms / loss 0.5%
# Di naskah, jangan mengklaim 1 Gbps teruji di Mininet; tuliskan
# kapasitas hasil penskalaan ini apa adanya di bagian Methods.
WAN_LINKS = {
    "wan1": {"port_s1": 11, "port_s2": 11, "bw_mbps": 100, "delay_ms": 5,
             "loss_pct": 0.0, "label": "MPLS"},
    "wan2": {"port_s1": 12, "port_s2": 12, "bw_mbps": 50, "delay_ms": 20,
             "loss_pct": 0.1, "label": "broadband"},
    "wan3": {"port_s1": 13, "port_s2": 13, "bw_mbps": 20, "delay_ms": 40,
             "loss_pct": 0.5, "label": "LTE"},
}
PRIMARY_WAN = "wan1"               # jalur awal semua trafik
REROUTE_WAN_CRITICAL = "wan2"      # QoS-aware: trafik kritis -> link ini
REROUTE_WAN_BULK = "wan3"          # QoS-aware: trafik bulk -> link ini
REROUTE_WAN_ALL = "wan2"           # non-QoS-aware: semua sah -> link ini

# --------------------------------------------------------------------------
# Trafik sah latar (selalu jalan selama baseline + serangan + cooldown)
# --------------------------------------------------------------------------
IPERF_PORTS = {"c1": 5201, "c2": 5202, "c3": 5203}   # port iperf3 di srv
IPERF_BG_PORTS = {"srv2": 5211, "srv3": 5212}        # iperf3 latar di srv2/3
LEGIT_TCP_MBPS = 10                # rate target iperf3 TCP per client
LEGIT_BG_UDP_MBPS = 2              # rate iperf3 UDP latar c2->srv2, c3->srv3
PING_INTERVAL_S = 0.2              # probe latency c1 -> srv

# --------------------------------------------------------------------------
# Serangan (hping3) -- HANYA ke TARGET_IP di dalam topologi Mininet lokal
# --------------------------------------------------------------------------
ATTACK_PPS_DEFAULT = 20000         # paket/detik per penyerang
ATTACK_DST_PORT = {"udp_flood": 53, "syn_flood": 80, "icmp_flood": 0}
FLASH_PARALLEL_STREAMS = 8         # iperf3 -P untuk flash crowd
FLASH_IPERF_PORTS = {"c1": 5221, "c2": 5222, "c3": 5223}  # server flash di srv

# --------------------------------------------------------------------------
# Detektor entropi
# --------------------------------------------------------------------------
DETECTOR_WINDOW_S = 1.0            # jendela statistik (detik)
DETECTOR_WARMUP_WINDOWS = 10       # jendela baseline sebelum alarm aktif
ENTROPY_STATIC_THRESHOLD = 1.2     # bit; alarm bila entropy_dst di bawah ini
RATE_STATIC_MIN_PPS = 5000         # ... DAN packet rate di atas ini
EWMA_ALPHA = 0.2                   # faktor peluruhan EWMA
EWMA_K_SIGMA = 3.0                 # ambang adaptif: baseline -/+ k*sigma
DETECTOR_MODE_DEFAULT = "ewma"     # static | ewma | both

# --------------------------------------------------------------------------
# Mitigasi
# --------------------------------------------------------------------------
RATE_LIMIT_MBPS = 2                # police rate per port penyerang
RATE_LIMIT_BURST = "64k"

# --------------------------------------------------------------------------
# Durasi fase per run (detik)
# --------------------------------------------------------------------------
BASELINE_S = 15                    # trafik normal saja (latih EWMA)
ATTACK_S = 30                      # fase skenario (serangan/flash/normal)
COOLDOWN_S = 10                    # trafik normal lagi setelah serangan
