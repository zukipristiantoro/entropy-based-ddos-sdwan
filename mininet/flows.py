"""Pembangunan flow rule OpenFlow untuk s1 (edge cabang) dan s2 (edge HQ).

Pilihan controller: TIDAK memakai Ryu. Kedua OVS dijalankan fail-mode
`secure` dan seluruh flow dipasang eksplisit oleh script ini (logika
"controller sederhana" tertanam di topology.py/mitigation.py). Alasan:
tidak ada dependensi tambahan, perilaku deterministik, dan rerouting
cukup dilakukan dengan memodifikasi flow per-sumber. Alternatif Ryu
didokumentasikan di README.

Kenapa flow eksplisit, bukan standalone/learning: tiga link WAN paralel
membentuk loop L2; learning switch standalone akan membanjiri broadcast
(ARP) mengelilingi loop. Flow per (src,dst) di bawah ini memaku setiap
pasangan host ke satu jalur WAN, sehingga tidak ada loop dan tidak ada
flooding.

Skema prioritas:
  200  flow per-sumber untuk client sah -> server (dimodifikasi saat
       rerouting; inilah tuas SD-WAN-nya)
  100  flow generik per-tujuan (penyerang, trafik latar, return path)
    0  tidak ada table-miss flow: paket tak dikenal di-drop (secure)
"""
import config


def _wan_port(wan, side):
    return config.WAN_LINKS[wan]["port_s1" if side == "s1" else "port_s2"]


def client_wan_map(mitigation_active, qos_aware):
    """Petakan client sah -> nama WAN sesuai kondisi mitigasi."""
    result = {}
    for name in config.CLIENTS:
        if not mitigation_active:
            result[name] = config.PRIMARY_WAN
        elif qos_aware:
            result[name] = (config.REROUTE_WAN_CRITICAL
                            if name in config.CRITICAL_CLIENTS
                            else config.REROUTE_WAN_BULK)
        else:
            result[name] = config.REROUTE_WAN_ALL
    return result


def flow_specs(mitigation_active=False, qos_aware=True):
    """Daftar (switch, flow_string) untuk keadaan yang diminta.

    Dipakai topology.py untuk pemasangan awal dan mitigation.py untuk
    rerouting/restore (add-flow --strict mengganti flow yang sama).
    """
    specs = []
    wan_of_client = client_wan_map(mitigation_active, qos_aware)
    srv = config.TARGET_IP

    # --- s1: client sah -> server utama (prioritas 200, tuas rerouting)
    for name, ip in config.CLIENTS.items():
        port = _wan_port(wan_of_client[name], "s1")
        specs.append((config.SW_BRANCH,
                      f"priority=200,ip,nw_src={ip},nw_dst={srv},"
                      f"actions=output:{port}"))
        specs.append((config.SW_BRANCH,
                      f"priority=200,arp,arp_spa={ip},arp_tpa={srv},"
                      f"actions=output:{port}"))

    # --- s1: semua host cabang -> server mana pun (generik, prioritas 100)
    # Mencakup penyerang (tetap di WAN primer saat mitigasi) dan trafik
    # latar ke srv2/srv3.
    primary_s1 = _wan_port(config.PRIMARY_WAN, "s1")
    for ip in config.SERVERS.values():
        specs.append((config.SW_BRANCH,
                      f"priority=100,ip,nw_dst={ip},"
                      f"actions=output:{primary_s1}"))
        specs.append((config.SW_BRANCH,
                      f"priority=100,arp,arp_tpa={ip},"
                      f"actions=output:{primary_s1}"))

    # --- s1: return path ke host cabang (port host masing-masing)
    for name, ip in {**config.CLIENTS, **config.ATTACKERS}.items():
        port = config.PORTS_S1[name]
        specs.append((config.SW_BRANCH,
                      f"priority=100,ip,nw_dst={ip},actions=output:{port}"))
        specs.append((config.SW_BRANCH,
                      f"priority=100,arp,arp_tpa={ip},"
                      f"actions=output:{port}"))

    # --- s2: ke server (port host masing-masing)
    for name, ip in config.SERVERS.items():
        port = config.PORTS_S2[name]
        specs.append((config.SW_HQ,
                      f"priority=100,ip,nw_dst={ip},actions=output:{port}"))
        specs.append((config.SW_HQ,
                      f"priority=100,arp,arp_tpa={ip},"
                      f"actions=output:{port}"))

    # --- s2: return path ke client sah mengikuti jalur rerouting yang sama
    for name, ip in config.CLIENTS.items():
        port = _wan_port(wan_of_client[name], "s2")
        specs.append((config.SW_HQ,
                      f"priority=200,ip,nw_dst={ip},actions=output:{port}"))
        specs.append((config.SW_HQ,
                      f"priority=200,arp,arp_tpa={ip},"
                      f"actions=output:{port}"))

    # --- s2: return path generik ke host cabang lain (penyerang)
    primary_s2 = _wan_port(config.PRIMARY_WAN, "s2")
    for ip in config.ATTACKERS.values():
        specs.append((config.SW_HQ,
                      f"priority=100,ip,nw_dst={ip},"
                      f"actions=output:{primary_s2}"))
        specs.append((config.SW_HQ,
                      f"priority=100,arp,arp_tpa={ip},"
                      f"actions=output:{primary_s2}"))
    return specs
