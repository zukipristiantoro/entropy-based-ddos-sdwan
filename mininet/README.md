# Paket Eksperimen Mininet — Entropy-based DDoS Detection & Mitigation for SD-WAN

Paket script siap jalan di laptop/VPS Linux untuk paper
*"Entropy-based DDoS detection and mitigation for SD-WAN traffic management"*
(metode: entropy threshold detection, rate limiting, traffic rerouting;
tambahan: adaptive EWMA threshold, ablasi 4 kondisi, false-positive
flash crowd, QoS-aware rerouting).

> **Status pengujian (jujur):** paket ini dibuat di mesin yang **tidak**
> memiliki Mininet/Open vSwitch/hping3/iperf3, sehingga **belum pernah
> dijalankan end-to-end**. Yang sudah diverifikasi di mesin pembuat hanya
> sintaks (`python3 -m py_compile`, `bash -n`), logika `analyze_logs.py`
> pada data contoh sintetis, dan mode `--dry-run` mitigasi. Daftar
> eksplisit bagian yang belum teruji ada di bagian terakhir README ini.
> Jalankan smoke test 1 run dulu (lihat di bawah) sebelum matriks penuh.

## Isi paket

| File | Fungsi |
|---|---|
| `config.py` | Semua parameter di satu tempat: IP, port, link WAN, ambang detektor, rate serangan/limit, durasi fase |
| `topology.py` | Topologi Mininet + orkestrasi satu run (baseline → skenario → cooldown), mode `--cli` interaktif |
| `flows.py` | Flow rule OpenFlow s1/s2 (controller sederhana tertanam, tanpa Ryu) |
| `detector.py` | Statistik berkala (`ovs-ofctl dump-flows` atau tshark), Shannon entropy dst IP/src IP/dst port, ambang statis + adaptif EWMA, CSV per jendela + log alarm |
| `mitigation.py` | Rate limiting (`tc` ingress police) + rerouting flow OVS, QoS-aware, mode ablasi `none/ratelimit/reroute/combined`, mode `--watch` file alarm dan `--dry-run` |
| `scenarios/` | `normal.py`, `flash_crowd.py`, `udp_flood.py`, `syn_flood.py`, `icmp_flood.py` (+ `common.py`: trafik sah latar, probe ping, timestamp serangan) |
| `run_all.sh` | Matriks skenario × ablasi × pengulangan, cek prasyarat, simpan `results/<timestamp>/`, panggil analisis |
| `analyze_logs.py` | Hitung throughput/loss/latency trafik sah, detection time, false-positive flash crowd → `summary.csv` |

## Topologi

```
c1 (10.0.0.11, kritis) --\
c2 (10.0.0.12, bulk)   ---- s1 == WAN1 MPLS      100 Mbps /  5 ms / loss 0%   == s2 -- srv  (10.0.0.100, target)
c3 (10.0.0.13, bulk)   ---- s1 == WAN2 broadband  50 Mbps / 20 ms / loss 0.1% == s2 -- srv2 (10.0.0.101)
a1 (10.0.0.21)         ---- s1 == WAN3 LTE        20 Mbps / 40 ms / loss 0.5% == s2 -- srv3 (10.0.0.102)
a2 (10.0.0.22)         --/
s1 = SD-WAN edge cabang, s2 = SD-WAN edge HQ (OVS)
```

- **Routing awal:** semua trafik cabang→HQ lewat WAN1. Flow prioritas-200
  per client sah adalah tuas rerouting; trafik penyerang dan trafik
  latar (c2→srv2, c3→srv3, penyebar distribusi dst IP agar entropi
  normal tidak terkonsentrasi di satu IP) tetap di WAN1.
- **QoS-aware rerouting:** saat alarm, c1 (kritis) pindah ke WAN2,
  c2/c3 (bulk) ke WAN3. Tanpa QoS-aware (`--no-qos-aware`) semua client
  sah pindah ke WAN2. Return path di s2 mengikuti jalur yang sama.
- **Controller:** tidak memakai Ryu. OVS berjalan `fail-mode secure`,
  flow dipasang eksplisit oleh `flows.py`. Alasan: tanpa dependensi
  tambahan, deterministik, dan tiga link paralel membentuk loop L2 yang
  akan membanjiri broadcast pada learning switch standalone. Alternatif
  Ryu: jalankan `ryu-manager` dengan app yang memasang flow yang sama
  (daftar flow di `flows.py` bisa diterjemahkan 1:1 ke `OFPFlowMod`),
  lalu ubah `topology.py` memakai `RemoteController` — tidak diperlukan
  untuk eksperimen ini.
- **Penyesuaian kapasitas link terhadap naskah:** naskah asli menyebut
  100 Mbps–1 Gbps. TCLink 1 Gbps di Mininet pada laptop/VPS tidak
  realistis (bottleneck CPU host). Kapasitas diskalakan turun
  (100/50/20 Mbps) dengan rasio antar-link dipertahankan. Di naskah,
  tuliskan angka hasil penskalaan ini apa adanya; jangan mengklaim
  1 Gbps teruji di Mininet.

## Instalasi (Ubuntu/Debian)

```bash
sudo apt update
sudo apt install -y mininet openvswitch-switch hping3 iperf3 \
    tshark tcpdump python3 iproute2 iputils-ping
sudo systemctl enable --now openvswitch-switch
sudo mn --test pingall   # verifikasi Mininet+OVS sehat, lalu Ctrl-C bila perlu
sudo mn -c               # bersihkan sisa pengujian
```

Semua script eksperimen butuh **sudo** (Mininet/OVS/tc/capture).
`analyze_logs.py` dan `mitigation.py --dry-run` tidak butuh sudo.

## Menjalankan

Smoke test dulu (1 run pendek, ±1 menit):

```bash
cd sdwan-resti-experiments/mininet
sudo python3 topology.py --scenario udp_flood --mitigation combined \
    --baseline 15 --duration 20 --cooldown 5 \
    --outdir results/smoke_udp_combined
python3 analyze_logs.py results/smoke_udp_combined
cat results/smoke_udp_combined/summary.csv
```

Satu run per skenario/ablasi:

```bash
sudo python3 topology.py --scenario syn_flood --mitigation ratelimit \
    --outdir results/syn_ratelimit_rep1
# opsi: --pps 50000  --rand-source  --detector-mode static|ewma|both
#       --no-qos-aware  --baseline/--duration/--cooldown (detik)
```

Matriks penuh (default: 3 skenario serangan × 4 ablasi + normal/flash
× `none,combined`, 3× pengulangan, ±55 detik/run ≈ 45 menit):

```bash
sudo ./run_all.sh
sudo REPS=5 ./run_all.sh                                  # untuk paper
sudo SCENARIOS="udp_flood syn_flood" REPS=3 ./run_all.sh  # subset
sudo FULL_MATRIX=1 ./run_all.sh                           # semua × 4 ablasi
```

Eksplorasi manual:

```bash
sudo python3 topology.py --cli
mininet> pingall
mininet> c1 iperf3 -c 10.0.0.100 -p 5201 -t 10   # perlu iperf3 -s di srv dulu
mininet> exit
```

Detektor/mitigasi mandiri (mis. saat CLI berjalan di terminal lain):

```bash
sudo python3 detector.py --out /tmp/detector.csv --alarm-file /tmp/alarm.flag --mode ewma
sudo python3 mitigation.py --mode combined --watch /tmp/alarm.flag
python3 mitigation.py --mode combined --action apply --dry-run   # tanpa sudo, hanya cetak perintah
```

## ⚠️ Peringatan keamanan

- `hping3` flood di paket ini **hanya** menargetkan `10.0.0.100` di dalam
  topologi Mininet lokal (ada validasi subnet di `scenarios/common.py`).
  **Jangan** menjalankan perintah hping3 dari paket ini ke jaringan nyata,
  IP publik, atau host di luar Mininet — itu dapat dianggap serangan DDoS
  sungguhan dan melanggar hukum/kebijakan penyedia jaringan.
- Jalankan di laptop/VPS milik sendiri, bukan di jaringan kantor/kampus
  bersama. Rate default 20.000 pps per penyerang cukup membebani CPU;
  naikkan `--pps` bertahap sambil memantau beban host.
- Tidak ada kredensial atau alamat eksternal di paket ini.

## Format log/CSV (yang dikirim balik ke Muse)

Per run di `results/<timestamp>/<skenario>_<ablasi>_rep<N>/`:

| File | Isi |
|---|---|
| `scenario.json` | skenario, ablasi, durasi fase, `attack_start`/`attack_stop` (epoch) |
| `detector.csv` | per jendela 1 dtk: `timestamp,entropy_dst_ip,entropy_src_ip,entropy_dst_port,packet_rate_pps,byte_rate_bps,alarm,threshold_entropy` |
| `detector_alarms.log` | baris alarm detektor |
| `mitigation.csv` | `timestamp,event,mode` (applied/removed) |
| `iperf_c1/c2/c3.json` | iperf3 TCP trafik sah ke srv |
| `iperf_bg_c2/c3.json` | iperf3 UDP latar (loss %) |
| `ping_c1.log` | probe latency c1→srv |
| `hping3_a1/a2.log` | keluaran penyerang |
| `topology_state.json` | IP/port/link |
| `summary.csv` | hasil `analyze_logs.py` (di folder timestamp) |

Kirim balik folder `results/<timestamp>/` utuh bila bisa (atau minimal
`summary.csv` + `detector.csv` + `scenario.json` tiap run). File hasil
run milik root; `sudo chown -R "$USER" results/` sebelum mengarsipkan.

Kolom `summary.csv` (format tetap untuk analisis lanjutan):
`run_dir,scenario,mitigation,rep,throughput_c1_mbps,throughput_total_mbps,legit_loss_percent,tcp_retransmits_c1,latency_ms_mean,latency_ms_p95,detection_time_s,mitigation_delay_s,alarm_windows,total_windows,false_positive_rate`

Definisi: detection time = alarm pertama − `attack_start`;
false-positive rate hanya untuk `normal`/`flash_crowd`
(jendela alarm ÷ total jendela fase skenario).

## Troubleshooting

- **`ovs-vsctl` gagal / OVS belum jalan:**
  `sudo systemctl start openvswitch-switch`, cek `sudo ovs-vsctl show`.
- **Interface/bridge nyangkut setelah run gagal:** `sudo mn -c`, lalu
  `ip link` pastikan tidak ada sisa `s1-eth*`; ulangi run.
- **Port iperf3 bentrok / "the server is busy":** sisa `iperf3 -s` dari
  run sebelumnya; `sudo pkill iperf3`, lalu `sudo mn -c`.
- **`tc ... RTNETLINK answers: File exists`:** qdisc ingress sisa run
  sebelumnya; mitigasi mencatatnya dan lanjut, tapi bersihkan dengan
  `sudo tc qdisc del dev s1-eth4 ingress` (idem `s1-eth5`) saat topologi
  masih hidup, atau cukup `sudo mn -c` di antara run.
- **Ping antar-host gagal di CLI:** cek flow terpasang
  `sudo ovs-ofctl dump-flows s1` dan `s2`; pastikan tidak ada controller
  lain yang menghapus flow.
- **Detektor tidak pernah alarm:** periksa `detector.csv` — entropi dst
  harus turun dan pps naik melewati ambang; coba `--detector-mode static`
  atau turunkan ambang di `config.py`. Pastikan fase baseline cukup
  (≥ warmup 10 jendela) sebelum serangan mulai.
- **CPU host 100% / hasil tidak stabil:** turunkan `--pps`, tutup aplikasi
  lain, atau jalankan di VPS dengan CPU lebih besar; catat spesifikasi
  host di naskah.

## Bagian yang BELUM TERUJI di mesin pembuat

Mesin pembuat tidak memiliki Mininet/OVS/hping3/iperf3 (dan paket ini
sengaja tidak memasangnya), jadi hal berikut **belum terverifikasi
berjalan** dan harus dibuktikan pada smoke test pertama di mesin Anda:

1. Pembangunan topologi, penomoran port OVS, dan pemasangan flow
   `flows.py` (termasuk tidak adanya loop/flooding pada 3 link paralel).
2. Konektivitas end-to-end (ping/iperf3) melewati flow eksplisit,
   termasuk ARP per-sumber.
3. Perintah hping3 tiap skenario (rate `-i u<us>`, `--rand-source`) dan
   apakah rate tercapai mendekati `--pps` di host Anda.
4. Pembacaan `ovs-ofctl dump-flows` oleh `detector.py` pada format
   keluaran OVS versi Anda, dan mode `--source tshark`.
5. Rate limiting `tc` ingress police pada interface penyerang dan
   interaksinya dengan qdisc TCLink.
6. Rerouting saat alarm (modifikasi flow prioritas-200 + return path)
   dan pemulihannya setelah run.
7. Orkestrasi `run_all.sh` penuh (matriks, `mn -c` antar-run, tee log).
8. Nilai ambang detektor default (statis 1,2 bit / 5.000 pps; EWMA
   k=3σ) — mungkin perlu kalibrasi dari `detector.csv` run pertama,
   terutama agar flash crowd tidak selalu false positive.
9. Flash crowd hanya memakai 3 host sah × 8 stream iperf3 paralel
   sebagai proksi; representativitasnya terhadap flash crowd nyata
   terbatas dan perlu dinyatakan sebagai limitasi di naskah.

Yang **sudah** terverifikasi di mesin pembuat: sintaks semua `.py`
(`py_compile`) dan `.sh` (`bash -n`), `analyze_logs.py` pada data contoh
sintetis, fungsi entropi/EWMA detektor, dan daftar perintah
`mitigation.py --dry-run`.
