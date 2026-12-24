# Simulator SD-WAN + Dataset Sintetik — Entropy-based DDoS Detection and Mitigation

Jalur eksperimen **simulator Python + dataset sintetik** untuk paper
*Entropy-based DDoS detection and mitigation for SD-WAN traffic management*.
Seluruh angka di paket ini berasal dari run yang benar-benar dieksekusi
(lihat `run_log.txt`); kode, seed, parameter, dan data mentah disertakan
agar hasil dapat direproduksi persis.

> **Pernyataan dataset sintetik.** `dataset_synthetic.csv` adalah data
> **sintetik** yang dihasilkan generator trafik di `sdwan_sim.py`.
> Data ini **bukan** hasil Mininet/Wireshark dan tidak boleh diklaim
> sebagai pengukuran testbed. Di naskah, nyatakan terbuka sebagai
> simulasi/dataset sintetik.

> **CPU cukup, GPU/Colab T4 tidak dipakai.** Simulasi ini berbasis
> jendela waktu dan agregat flow/entropy (multinomial + aritmetika
> antrian), murni CPU-bound dan selesai ±9 detik di mesin ini.
> GPU tidak memberi manfaat untuk beban sekecil ini.

## Cara rerun persis

```bash
cd ~/workspace/sdwan-resti-experiments/simulator
python3 run_experiments.py
```

Menghasilkan ulang `dataset_synthetic.csv`, `summary_tables.csv`,
`stats_tests.csv`, dan `figures/*.png`. Lingkungan run final:
Python 3.12.3, numpy 1.26.4, pandas 2.1.4, scipy 1.11.4,
matplotlib 3.6.3 (detail di `run_log.txt`). Seed tetap 1–12 per
skenario × kondisi, sehingga rerun menghasilkan angka yang sama.

## Desain simulator

- **Topologi.** Satu kantor cabang → HQ/data center lewat 3 link WAN:
  MPLS 100 Mbps / propagasi 8 ms / loss dasar 0,01% / batas 25.000 pps;
  broadband 200 Mbps / 25 ms / 0,1% / 40.000 pps;
  LTE 50 Mbps / 45 ms / 0,5% / 12.000 pps.
  Kebijakan awal: seluruh trafik sah lewat MPLS (link terbaik).
- **Skala trafik.** Naskah awal menyebut 100 Mbps–1 Gbps. Kapasitas
  agregat di sini 350 Mbps; trafik sah dasar ±57,6 Mbps dan total
  trafik yang ditawarkan saat serangan tertinggi mencapai ±258 Mbps
  (ICMP high), yaitu di dalam rentang tersebut dengan skala cabang
  yang realistis. Memaksakan 1 Gbps pada satu cabang tidak realistis,
  jadi skala disesuaikan dan dinyatakan di sini.
- **Model antrian per link** (diskrit per jendela 1 detik):
  utilisasi ρ = max(utilisasi bandwidth, utilisasi pps).
  Bila ρ > 1, kelebihan trafik dibuang proporsional (loss = 1 − 1/ρ).
  Latensi = propagasi + antrian, dengan antrian aproksimasi M/D/1-ish
  `min(buffer_drain, ρ/(1,01−ρ))` ms dan buffer 1.000 paket
  (buffer_drain MPLS = 72 ms, sehingga latensi jenuh di 80 ms).
  Batas pps dimodelkan eksplisit agar SYN flood (paket kecil)
  membebani router meski bandwidth-nya kecil.
- **Generator trafik per jendela 1 detik.** Trafik sah:
  laju ~ Normal(8.000, 600) pps, ukuran rata-rata 900 B (±57,6 Mbps),
  IP tujuan Zipf atas 200 IP, port tujuan atas 20 port, 30% trafik
  kritis (QoS). Flash crowd sah: laju sah ×2,2 dengan 60% menuju
  1 layanan populer. Serangan ke 1 IP korban lewat MPLS:
  UDP flood 8k/20k/40k pps × 512 B; SYN flood 15k/40k/80k pps × 64 B;
  ICMP flood 5k/12k/25k pps × 1.000 B (low/medium/high).
  Timeline tiap run 120 jendela: 0–29 normal, 30–89 event,
  90–119 pemulihan.
- **Deteksi.** Shannon entropy IP tujuan per jendela (entropy port
  tujuan juga dicatat). Dua metode dibandingkan:
  (a) threshold statis H < 4,0 bit;
  (b) adaptif EWMA, alarm bila H < μ − kσ dengan α = 0,05, k = 3,
  μ/σ diinisialisasi dari 20 jendela normal pertama dan **tidak
  diperbarui pada jendela alarm** (freeze-on-alarm, lihat catatan
  perubahan desain). Mitigasi dipicu alarm EWMA, aktif mulai
  jendela berikutnya, hold minimum 10 jendela.
- **Mitigasi.** *Rate limiting*: trafik ke IP tujuan dominan dibatasi
  maksimum setara 10 Mbps di edge (saat flash crowd, pembatasan ini
  ikut menekan trafik sah ke layanan populer — disengaja dimodelkan
  agar biaya false alarm terlihat). *Rerouting QoS-aware*: trafik
  kritis 30% tetap di MPLS, trafik biasa 50% broadband + 20% LTE;
  trafik serangan tetap menuju korban lewat MPLS. Entropy dihitung
  pada trafik setelah rate limiting di edge.
- **Ablasi 4 kondisi:** `none`, `rate_limit`, `reroute`, `combined`.
  **11 skenario:** normal, flash_crowd, dan 3 jenis serangan ×
  3 intensitas. **12 seed** per skenario × kondisi (528 run,
  63.360 baris dataset). Metrik fase event: packet loss sah,
  throughput sah, latensi sah, detection time, detection rate,
  false positive rate (termasuk alarm saat flash crowd).
  Ringkasan mean ± CI 95% di `summary_tables.csv`; uji Wilcoxon
  signed-rank berpasangan per seed di `stats_tests.csv`.

Semua parameter di atas dipilih a priori sebagai nilai wajar skala
cabang dan didokumentasikan di `sdwan_sim.py` sebelum hasil akhir;
tidak ada tuning diam-diam untuk mempercantik angka.

### Catatan perubahan desain (transparansi)

Run awal memperbarui baseline EWMA pada semua jendela, termasuk saat
serangan. Hasilnya baseline terkontaminasi: μ/σ ikut runtuh dan alarm
berhenti setelah ±3 jendela (detection rate per jendela hanya ±4,4%
pada kondisi tanpa mitigasi). Ini kegagalan desain yang dikenal pada
detektor adaptif, jadi diperbaiki dengan prinsip standar
freeze-on-alarm (sampel anomali tidak dipelajari sebagai baseline).
Parameter α, k, dan threshold statis **tidak** diubah. Seluruh angka
final berasal dari run setelah perbaikan; kedua run tercatat di
`run_log.txt`.

## Hasil utama (dari `summary_tables.csv`, mean 12 seed)

### Ablasi pada serangan intensitas tinggi (fase event)

| Skenario | Kondisi | Loss sah (%) | Throughput sah (Mbps) | Latensi sah (ms) |
|---|---|---:|---:|---:|
| UDP high | none | 54,83 | 26,06 | 80,0 |
| UDP high | rate_limit | 0,93 | 57,25 | 11,3 |
| UDP high | reroute | 14,26 | 49,54 | 41,0 |
| UDP high | combined | 1,07 | 57,16 | 25,1 |
| SYN high | none | 71,56 | 16,42 | 80,0 |
| SYN high | rate_limit | 10,28 | 51,75 | 80,0 |
| SYN high | reroute | 21,88 | 45,14 | 37,3 |
| SYN high | combined | 1,34 | 57,00 | 26,9 |
| ICMP high | none | 61,17 | 22,41 | 80,0 |
| ICMP high | rate_limit | 1,03 | 57,18 | 11,3 |
| ICMP high | reroute | 17,08 | 47,91 | 39,7 |
| ICMP high | combined | 1,17 | 57,10 | 25,1 |

Combined vs none signifikan pada ketiga serangan high untuk loss,
throughput, dan latensi (Wilcoxon berpasangan per seed, p = 0,0005).
Pola yang sama pada intensitas medium. Catatan jujur:

- **Rate limiting saja latensinya lebih rendah daripada combined**
  (11,3 vs 25,1 ms) karena rerouting memindah trafik ke link yang
  lebih lambat; combined unggul terutama saat rate limiting saja
  tidak cukup (SYN high: loss 10,28% → 1,34%).
- **Rate limiting berbasis Mbps tidak cukup untuk SYN flood**:
  cap 10 Mbps masih menyisakan ±19.500 pps paket kecil sehingga
  batas pps MPLS tetap jenuh (latensi 80 ms). Perlu cap berbasis
  pps juga — temuan untuk dibahas di naskah, bukan disembunyikan.
- **Serangan low**: combined sedikit *lebih buruk* daripada none
  (loss 0,15% vs 0,04% pada UDP/SYN low) karena rerouting ke LTE
  yang lossy dan latensi lebih tinggi, padahal serangan low belum
  menyebabkan kemacetan berarti.
- **Kondisi normal**: combined vs none praktis identik
  (loss 0,015% vs 0,010%, p ≈ 0,10), jadi mitigasi tidak merugikan
  saat tidak ada serangan — kecuali false alarm di bawah.

### Flash crowd: biaya false alarm (hasil negatif, dilaporkan apa adanya)

| Kondisi | Loss sah (%) | Throughput sah (Mbps) | Latensi sah (ms) |
|---|---:|---:|---:|
| none | 20,54 | 99,99 | 80,0 |
| rate_limit | 51,59 | 61,47 | 10,7 |
| reroute | 0,51 | 125,87 | 25,4 |
| combined | 51,65 | 61,38 | 25,0 |

Entropy IP tujuan saja **tidak dapat membedakan** flash crowd sah
dari serangan: kedua metode alarm 100% jendela flash crowd, dan
rate limiting yang terpicu false alarm memotong trafik sah ke
layanan populer sehingga combined jauh lebih buruk daripada none.
Rerouting saja justru terbaik saat flash crowd. Implikasi desain:
rate limiting tidak boleh dipicu entropy IP saja; perlu fitur
pembeda. Dataset menunjukkan kandidatnya: entropy **port** tujuan
tetap normal saat flash crowd (±3,93 bit, sama seperti normal)
tetapi runtuh saat serangan (0,68–2,99 bit), karena trafik sah
flash crowd tetap memakai port beragam sedangkan flood memakai
satu port. Kombinasi entropy IP + port layak diusulkan sebagai
perbaikan/future work (belum diuji sebagai detektor di paket ini).

### Deteksi: statis vs EWMA

- **Detection rate** (rata-rata 9 skenario serangan, kondisi none):
  EWMA **100%**, statis **77,2%**. Threshold statis 4,0 bit melewatkan
  serangan low (UDP low 0,3%, ICMP low 0%) karena entropy hanya turun
  ke 4,46/5,24 bit dari baseline normal 7,15 bit; EWMA menangkapnya
  karena threshold-nya mengikuti baseline (±7,10 bit).
- **False positive rate** jendela normal: EWMA 0,4%, statis 0%.
- **Alarm saat flash crowd**: keduanya 100% (lihat di atas).
- **Detection time** EWMA: 0 detik (alarm pada jendela pertama
  serangan) di semua skenario serangan dan seed, karena penurunan
  entropy bersifat seketika dalam model jendela 1 detik ini.
  Angka ini optimistis khas simulasi; di testbed nyata akan ada
  jitter dan jendela parsial.

## Berkas

- `sdwan_sim.py` — simulator (topologi, generator, detektor, mitigasi).
- `run_experiments.py` — menjalankan 11 × 4 × 12 run, ringkasan,
  uji statistik, dan figur.
- `dataset_synthetic.csv` — 63.360 baris × 20 kolom berlabel
  (seed, scenario, condition, window, phase, label
  normal/flash_crowd/udp_flood/syn_flood/icmp_flood, entropy IP/port,
  threshold, alarm, mitigation_active, laju paket/byte, throughput,
  loss, latensi). ±15 MB.
- `summary_tables.csv` — agregat per skenario × kondisi
  (mean, CI 95%, n = 12 seed).
- `stats_tests.csv` — Wilcoxon berpasangan per seed
  (tiap mitigasi vs none × loss/throughput/latensi).
- `figures/fig1_entropy_timeseries_udp_high.png` — entropy IP tujuan
  normal → serangan → mitigasi, threshold statis vs EWMA (300 dpi).
- `figures/fig2_ablation_loss_throughput_latency.png` — ablasi
  loss/throughput/latensi serangan high, bar + error bar CI 95%.
- `figures/fig3_detection_vs_false_positive.png` — detection rate vs
  false positive rate statis vs EWMA, termasuk flash crowd.
- `run_log.txt` — perintah, waktu, versi library, seed, durasi,
  termasuk run awal sebelum perbaikan freeze-on-alarm.

## Keterbatasan model

1. **Sintetik dan agregat.** Tidak ada paket/flow nyata, tidak ada
   dinamika TCP (retransmisi, congestion control), tidak ada jitter
   per paket. Latensi adalah estimasi propagasi + antrian agregat,
   bukan pengukuran.
2. **Entropy sangat stabil** pada trafik normal (σ kecil karena
   ±8.000 paket/jendela), sehingga threshold EWMA sangat ketat dan
   detection rate 100% / detection time 0 s adalah batas atas
   optimistis, bukan janji performa testbed.
3. **Serangan satu korban, satu port, laju konstan.** Serangan
   terdistribusi multi-korban, pulsing, atau spoofing dengan
   distribusi tujuan menyebar akan menghasilkan penurunan entropy
   lebih kecil dan belum dimodelkan.
4. **Mitigasi ideal.** Rate limiting mengasumsikan IP dominan
   teridentifikasi sempurna di edge; rerouting mengasumsikan
   perpindahan seketika tanpa biaya signaling/konvergensi SD-WAN.
5. **Flash crowd ekstrem** (60% ke satu layanan, ×2,2) adalah kasus
   berat yang disengaja; flash crowd lebih ringan mungkin tidak
   memicu alarm sebesar ini.
6. Hasil hanya berlaku untuk parameter skala cabang di atas;
   generalisasi ke kapasitas/komposisi trafik lain perlu
   analisis sensitivitas terpisah (belum dilakukan di paket ini).
