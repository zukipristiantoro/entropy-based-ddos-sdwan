# Uji Detektor Entropy Port — SDWAN_RESTI (addendum 24 Desember 2026)

User memilih menguji detektor entropy port sebelum hasil masuk naskah.
Paket ini menguji apakah entropy port tujuan dapat membedakan flash
crowd sah dari serangan DDoS, setelah hasil lama menunjukkan detektor
entropy IP tujuan saja alarm 100% saat flash crowd dan mitigasi
gabungan yang terpicu false alarm itu merugikan (loss sah 51,65% vs
20,54% tanpa mitigasi). Hasil lama tidak diubah; modul ini mereplikasi
simulator lama persis (validasi selisih maksimum ~1e-15 terhadap
`simulator/summary_tables.csv` dan `dataset_synthetic.csv`) lalu
menambah fitur dan kebijakan baru secara transparan.

## Cara rerun

```bash
cd ~/workspace/sdwan-resti-experiments/port-entropy
python3 run_port_entropy.py
```

Seed 1–12 sama seperti paket lama. Keluaran: `detector_variants.csv`,
`sensitivity.csv`, `mitigation_policies.csv`, `stats_tests.csv`,
`figures/fig1_detector_variants.png`, `figures/fig2_mitigation_loss.png`,
`run_log.txt`. Durasi ±33 detik di CPU.

## Artefak ICMP pada entropy port lama (penting, dinyatakan terbuka)

Di `simulator/sdwan_sim.py`, paket serangan semua jenis dimasukkan ke
bin port 0 (`port_counts[0] += atk_offer_pps`), termasuk ICMP. Padahal
**ICMP tidak memiliki port**. Entropy port tercatat untuk ICMP flood
(1,50–2,99 bit) karena itu artefak pemodelan, bukan sifat trafik ICMP
nyata. Paket ini menghitung dua versi:

- `h_port_all` ("naif"): seperti simulator lama, ICMP di bin port 0.
- `h_port_l4` ("jujur"): entropy port hanya dari trafik TCP/UDP; paket
  ICMP dikeluarkan dari distribusi port. Untuk UDP/SYN flood keduanya
  sama; untuk ICMP flood `h_port_l4` tetap ~3,93 bit (normal).

Fallback jujur untuk ICMP yang diuji: **fraksi paket ICMP**
(`icmp_share`), teramati di edge dari field protokol IP, ambang >10%
dipilih a priori (sensitivitas 1/5/10/20% di `sensitivity.csv`).
Keterbatasan: generator trafik sah simulator tidak mengandung ICMP
sama sekali (baseline share = 0) dan flash crowd dimodelkan murni
TCP/UDP, sehingga separasi `icmp_share` di sini batas atas optimistis.
Di jaringan nyata ada ICMP sah (ping, unreachable, PMTUD) dan flash
crowd tidak mengubahnya banyak, tetapi ambang 10% tetap harus
divalidasi di Mininet/CIC-DDoS2019 sebelum diklaim umum.

## Desain uji

- Kalibrasi threshold **hanya dari trafik normal**: EWMA α=0,05, k=3
  (sama seperti detektor lama, a priori), μ/σ dari 20 jendela warmup
  normal pertama tiap run, freeze-on-alarm per fitur. Sensitivitas
  k=2–5 dilaporkan terpisah; tidak ada tuning pada label
  serangan/flash crowd.
- Evaluasi detektor offline pada run tanpa mitigasi (entropy tidak
  terpengaruh rate limiting), 11 skenario × 12 seed. Metrik: detection
  rate per skenario serangan (fraksi jendela event alarm), false
  positive rate jendela normal pasca-warmup, alarm rate flash crowd,
  detection time. Mean + CI95 antar-seed di `detector_variants.csv`.
- Kriteria pemilihan varian dinyatakan di muka: alarm flash crowd
  rendah **tanpa** mengorbankan detection rate serangan mana pun.
- Konsekuensi mitigasi: 8 skenario (normal, flash crowd, UDP/SYN/ICMP
  low+high) × 6 kebijakan × 12 seed. Hold 10 jendela, aktif mulai
  jendela berikutnya, parameter mitigasi sama seperti lama.

Varian detektor: `ip_only` (lama), `static_ip` (lama, 4,0 bit),
`port_only_naive`, `port_only_honest`, `and_naive`, `and_honest`,
`or_naive`, `or_honest`, `two_stage_confirm` (alarm IP **dan**
(port_l4 runtuh **atau** icmp_share >10%)).

Kebijakan mitigasi: `none`, `old_combined` (alarm IP → rate limit +
reroute), `old_reroute`, `and_combined` (AND jujur → rate limit +
reroute), `two_stage_portonly` (waspada IP → reroute; konfirmasi port
→ rate limit), `two_stage` (waspada IP → reroute; konfirmasi
port/icmp_share → rate limit + reroute).

## Hasil detektor (EWMA k=3, mean 12 seed)

| Varian | Detection mean 9 serangan | Detection terburuk | Alarm flash crowd | FPR normal |
|---|---:|---:|---:|---:|
| ip_only (lama) | 100% | 100% | **100%** | 0,42% |
| static_ip (lama) | 77,2% | 0% (ICMP low) | 100% | 0% |
| port_only_naive | 100% | 100% | 0% | 0,33% |
| port_only_honest | 66,8% | 0,3% (semua ICMP) | 0% | 0,33% |
| and_naive | 100% | 100% | 0% | 0% |
| and_honest | 66,8% | 0,3% (semua ICMP) | 0% | 0% |
| or_honest | 100% | 100% | 100% | 0,75% |
| **two_stage_confirm** | **100%** | **100%** | **0%** | **0%** |

- Entropy port memang membedakan flash crowd dari UDP/SYN flood di
  semua intensitas (detection 100% termasuk low, alarm flash crowd 0%).
- Tetapi varian port/AND yang **jujur melewatkan seluruh ICMP flood**
  (detection 0,3% = false alarm acak), karena ICMP tidak punya port.
  Angka 100% pada varian "naif" untuk ICMP adalah artefak bin port 0
  dan **tidak boleh masuk naskah**.
- OR tidak membantu: mewarisi alarm flash crowd 100% dari IP.
- `two_stage_confirm` satu-satunya varian yang memenuhi kriteria di
  muka: detection 100% di 9 skenario serangan (detection time 0 detik,
  batas atas optimistis model jendela 1 detik), alarm flash crowd 0%,
  FPR normal 0%.
- Sensitivitas: k=2 menaikkan alarm flash crowd two-stage ke 1,53%
  dan FPR ke 0,25%; k=3–5 identik. Ambang icmp_share 1–20% identik
  (share serangan ICMP low saja ±38% sebelum mitigasi). Kesimpulan
  tidak bergantung pada tuning halus, tetapi separasi sebesar ini khas
  data sintetik yang sangat stabil.

## Hasil mitigasi (fase event, mean 12 seed)

Loss trafik sah (%):

| Skenario | none | old_combined | old_reroute | and_combined | two_stage_portonly | two_stage |
|---|---:|---:|---:|---:|---:|---:|
| flash_crowd | 20,54 | 51,65 | 0,51 | 20,54 | 0,51 | **0,51** |
| udp_flood_high | 54,83 | 1,07 | 14,26 | 1,07 | 1,07 | **1,07** |
| syn_flood_high | 71,56 | 1,34 | 21,88 | 1,34 | 1,34 | **1,34** |
| icmp_flood_high | 61,17 | 1,17 | 17,07 | 59,98 | 16,76 | **1,17** |
| udp/syn/icmp low | 0,03–1,02 | 0,15–0,17 | 0,15–0,17 | 0,15–1,00 | 0,15–0,17 | 0,15–0,17 |
| normal | 0,01 | 0,02 | 0,02 | 0,01 | 0,02 | 0,02 |

- **Flash crowd**: two_stage loss 0,51%, throughput 125,87 Mbps,
  latensi 25,4 ms — sama dengan reroute saja, jauh lebih baik dari
  old_combined (51,65%, 61,38 Mbps) dan none (20,54%, 99,99 Mbps);
  Wilcoxon per seed p=0,0005 untuk loss/throughput/latensi vs keduanya.
  Rate limiting tidak pernah aktif saat flash crowd (0% jendela),
  rerouting aktif 98,3% jendela event.
- **Serangan high**: two_stage identik persis dengan old_combined
  (loss 1,07/1,34/1,17%), karena konfirmasi selalu terpenuhi sejak
  jendela pertama. Tidak ada pengorbanan performa mitigasi.
- `and_combined` jujur berbahaya untuk ICMP (loss 59,98%, nyaris tanpa
  mitigasi) dan membuang manfaat rerouting saat flash crowd (20,54%).
- `two_stage_portonly` aman saat flash crowd tetapi ICMP high hanya
  tertolong rerouting (loss 16,76%).
- Serangan low dan normal: two_stage sama dengan old_combined,
  termasuk nuansa lama bahwa mitigasi sedikit merugikan pada serangan
  low (loss 0,15% vs 0,03–0,04% none untuk UDP/SYN low).

## Rekomendasi masuk naskah

**Layak masuk sebagai metode final: detektor dua tahap**
(waspada entropy IP → rerouting; konfirmasi entropy port TCP/UDP atau
fraksi ICMP → rate limiting). Ini mengubah temuan negatif flash crowd
dari keterbatasan murni menjadi kontribusi desain yang teruji, tanpa
mengorbankan hasil ablasi serangan.

Kalimat Methods yang jujur (Inggris, sesuaikan gaya naskah):

> "Detection is two-stage. A collapse of destination-IP entropy below
> its EWMA baseline (alpha = 0.05, k = 3, calibrated on normal traffic
> only) raises an alert that triggers QoS-aware rerouting. Rate
> limiting, which can harm legitimate traffic under false alarms, is
> applied only after confirmation: a simultaneous collapse of
> destination-port entropy computed over TCP/UDP traffic, or an ICMP
> packet share above 10%. ICMP carries no port information, so
> port entropy alone cannot confirm ICMP floods; the protocol-share
> condition covers that case."

Kalimat Results yang jujur:

> "The IP-entropy detector alone alarmed on 100% of legitimate
> flash-crowd windows, and the resulting rate limiting increased
> legitimate loss to 51.7%. Port entropy separated flash crowds from
> UDP and SYN floods at all intensities but, computed honestly over
> TCP/UDP traffic, missed ICMP floods entirely. The two-stage detector
> retained 100% detection across the nine attack scenarios with 0%
> flash-crowd alarms and 0% false positives on normal traffic in
> simulation; under flash crowd, legitimate loss fell to 0.5%
> (throughput 125.9 Mbps), while mitigation performance under
> high-rate floods was unchanged (loss 1.1-1.3%)."

Keterbatasan yang tetap wajib ditulis:

1. Seluruh hasil sintetik agregat jendela 1 detik, bukan
   Mininet/Wireshark; detection 100% dan detection time 0 detik adalah
   batas atas optimistis karena entropy normal sangat stabil.
2. Flash crowd dimodelkan ekstrem dan murni TCP/UDP dengan port
   beragam; flash crowd ke satu port layanan (mis. satu endpoint
   HTTPS dominan) akan menekan entropy port juga dan dapat
   mengkonfirmasi alarm secara keliru — belum dimodelkan.
3. Baseline ICMP sah = 0 di generator; ambang icmp_share 10% belum
   divalidasi terhadap trafik ICMP sah nyata.
4. Serangan satu korban, satu port, laju konstan; serangan UDP/SYN
   dengan port tujuan acak/terdistribusi lebar akan melemahkan
   konfirmasi entropy port — belum dimodelkan, kandidat uji lanjutan
   dan validasi Mininet/CIC-DDoS2019.
5. Mitigasi ideal (identifikasi IP dominan sempurna, rerouting
   seketika), sama seperti paket lama.

## Berkas

- `port_entropy_sim.py` — simulator turunan + definisi varian/kebijakan.
- `run_port_entropy.py` — evaluasi, sensitivitas, statistik, figur.
- `detector_variants.csv` — metrik per varian × skenario (mean, CI95).
- `mitigation_policies.csv` — loss/throughput/latency per kebijakan.
- `sensitivity.csv`, `stats_tests.csv`, `run_log.txt`.
- `figures/fig1_detector_variants.png` — detection vs alarm flash crowd.
- `figures/fig2_mitigation_loss.png` — loss per kebijakan.
