# REPORT — Eksperimen Tingkat 1 revisi SDWAN_RESTI (25 Des 2026)

Empat eksperimen validitas dari review eksternal. Semua angka dari run
nyata, seed 1–12 (simulator) dan jendela CIC yang sama seperti analisis
sebelumnya. Hasil lama tidak diubah; mode oracle mereplikasi angka lama
persis (max |diff| loss = 0,0 pada skenario yang dicek). Hasil ini kemudian dimasukkan ke naskah
setelah persetujuan penulis.

Definisi non-oracle: saat alert, seluruh agregat destinasi dominan
(sah + serangan) di-reroute 30/50/20 MPLS/broadband/LTE, sah ke
destinasi lain tetap MPLS; saat terkonfirmasi, cap 10 Mbps ke agregat
destinasi dominan dibagi proporsional terhadap offered Mbps (asumsi
FIFO agregat), jadi sah ke korban ikut ter-cap faktor yang sama.
Destinasi dominan diasumsikan teridentifikasi dari IP tujuan terbanyak
teramati; yang dihilangkan hanya pemisahan sah-vs-serangan.

## 1. Non-oracle vs oracle (loss sah % fase event, mean 12 seed)

| Skenario | None | Two-stage oracle (lama) | Two-stage non-oracle | Reroute-only oracle | Reroute-only non-oracle |
|---|---:|---:|---:|---:|---:|
| Flash crowd | 20,54 | 0,51 | **0,46** | 0,51 | 0,46 |
| UDP medium | 28,32 | 0,63 | **3,58** | 1,03 | 0,49 |
| UDP high | 54,83 | 1,07 | **4,22** | 14,26 | 6,05 |
| SYN medium | 47,88 | 0,95 | **2,76** | 13,03 | 0,81 |
| SYN high | 71,56 | 1,34 | **3,90** | 21,88 | 21,88 |
| ICMP medium | 34,89 | 0,74 | **3,74** | 4,17 | 0,60 |
| ICMP high | 61,17 | 1,17 | **4,36** | 17,07 | 14,36 |

Throughput two-stage non-oracle 54,95–56,43 Mbps pada serangan
(oracle 57,00–57,42); latency non-oracle 10,6–10,8 ms (oracle
25,1–26,9 ms) karena sah non-dominan tetap di MPLS berlatensi rendah.
Semua perbedaan loss oracle-vs-non-oracle signifikan Wilcoxon
berpasangan per seed p=0,0005; non-oracle vs none juga p=0,0005 di
semua skenario (`exp1_stats.csv`).

Interpretasi jujur:
- Klaim mitigasi **bertahan tanpa oracle**, tetapi melemah: loss serangan
  high naik dari 1,07–1,34% menjadi **3,90–4,36%**. Lantai loss itu
  didominasi collateral cap: sah ke korban (3,57% trafik sah) ikut
  terpotong proporsional.
- Flash crowd tidak dirugikan non-oracle (0,46% vs 0,51%).
- Reroute-only non-oracle justru sering **lebih baik** dari oracle
  (serangan ikut tersebar ke link lain), kecuali latency-nya jauh lebih
  buruk saat high (74,6–80,2 ms vs 37,3–41,0 ms) karena link tujuan
  ikut jenuh. Ini bukan keunggulan metode, melainkan konsekuensi
  menyebar beban serangan; harus dinyatakan bila dilaporkan.
- Angka oracle lama adalah batas atas dengan pemisahan sempurna dan
  tidak boleh lagi jadi angka headline tanpa label itu.

## 2. Flash crowd satu port (negatif, sesuai dugaan batas)

| Kebijakan | Alert % | Confirm % | Rate-limit aktif % | Loss sah % | Throughput Mbps |
|---|---:|---:|---:|---:|---:|
| Multi-port, two-stage non-oracle (lama) | 100 | 0 | 0 | 0,46 | 125,94 |
| Satu port, none | 100 | 100 | 0 | 20,65 | 99,99 |
| Satu port, reroute-only non-oracle | 100 | 100 | 0 | 0,46 | 126,47 |
| Satu port, two-stage non-oracle | 100 | 100 | 98,33 | **52,99** | 59,64 |
| Satu port, two-stage oracle | 100 | 100 | 98,33 | 51,61 | 61,12 |

Entropy port turun 3,93 → 2,20 bit; detektor **tidak bisa membedakan**
flash crowd satu layanan dari serangan. Konfirmasi palsu 100% dan
rate limiting merugikan jauh lebih besar daripada tanpa mitigasi
(52,99% vs 20,65%), persis kegagalan yang dulu diperbaiki untuk flash
multi-port. Reroute-only tetap aman (0,46%). Ini batas nyata metode,
bukan artefak: satu-satunya pembeda yang tersisa adalah konteks di
luar entropy (mis. reputasi layanan, pola sumber), di luar cakupan
detektor ini.

## 3. ICMP sah (ambang 10% adalah tebing)

Two-stage non-oracle; confirm/rate-limit/loss fase event (normal:
jendela ≥20):

| Skenario | ICMP sah | Alert % | Confirm % | Rate-limit % | Loss % |
|---|---:|---:|---:|---:|---:|
| Normal | 1% / 5% | 0,42 / 0,33 | 0 / 0 | 0 / 0 | 0,01 / 0,01 |
| Normal | 15% | 0,42 | 0,42 | 4,17 | 0,01 |
| Flash crowd | 1% | 100 | 0 | 0 | 0,45 |
| Flash crowd | 5% | 100 | 0,14 | 1,39 | 1,21 |
| Flash crowd | 15% | 100 | **100** | 98,33 | **52,95** |
| ICMP flood medium | 0–15% | 100 | 100 | 98,33 | 3,73–3,75 |
| ICMP flood high | 0–15% | 100 | 100 | 98,33 | 4,35–4,36 |

- Baseline ICMP sah ≤5% aman; serangan ICMP tetap terkonfirmasi dan
  loss tidak berubah berarti pada semua level.
- Pada 15% (> ambang 10%), flash crowd terkonfirmasi palsu 100% dan
  loss 52,95%, sama parahnya dengan flash satu port. Di trafik normal
  dampaknya kecil karena konfirmasi mensyaratkan alert IP (jarang) dan
  cap agregat normal tidak mengikat.
- Jadi jalur ICMP-share hanya valid bila baseline ICMP sah jaringan
  target **di bawah ambang**; ambang absolut 10% rapuh terhadap
  baseline. Perbaikan yang jujur untuk diusulkan (belum diuji di sini):
  ambang adaptif terhadap baseline ICMP terukur, bukan konstanta.

## 4. Analog konfirmasi flow-level di CIC (campuran)

Threshold dari 61 jendela benign murni ≥10 flow: alert H_dst_ip < 1,103
(sama seperti lama); konfirmasi lama H_dst_port < 0,180; analog flow
H_dst_port > 3,634 (median benign 1,907). Detection rate jendela
serangan dominan ≥50%:

| Serangan | n jendela | Alert | Two-stage lama | Two-stage flow (baru) | Two-stage flow, jendela ≥50 flow |
|---|---:|---:|---:|---:|---:|
| Portmap | 176 | 72,2% | 32,4% | 4,0% | 100% (n=7) |
| Syn | 70 | 98,6% | 2,9% | **90,0%** | 100% (n=63) |
| UDP | 85 | 45,9% | 9,4% | **24,7%** | 80,8% (n=26) |
| UDP-lag | 188 | 64,9% | 2,7% | **42,6%** | 88,0% (n=75) |
| UDPLag | 118 | 40,7% | 5,9% | 1,7% | 0% (n=1) |
| WebDDoS | 25 | 64,0% | 16,0% | 0% | — (n=0) |

FPR benign two-stage flow: 0% (semua 182 jendela dan subset ≥10 flow),
sama seperti two-stage lama pada subset ≥10 flow; konfirmasi flow
sendirian FPR 1,64% pada ≥10 flow. Pooled detection 662 jendela:
two-stage flow 26,1% vs lama 12,5%. Sensitivitas k=2–5 (eksploratori,
`exp4_cic_sensitivity.csv`) tidak mengubah pola.

Interpretasi jujur:
- Arah sinyal terbalik memang dapat dipakai: pada jendela bervolume
  besar konfirmasi flow bekerja (≥50 flow: 80,8–100% kecuali UDPLag
  n=1), dan Syn naik 2,9% → 90,0%.
- Tetapi **bukan validasi umum**: Portmap/UDPLag/WebDDoS tetap gagal
  karena jendelanya kecil (median 3–12 flow) sehingga entropy port
  tidak mungkin melewati 3,634 bit. Sinyal ini terkonfounding jumlah
  flow per jendela (plafon entropy naik dengan n; jendela Syn median
  32.273 flow vs benign kecil). Kenaikan entropy sebagian adalah
  efek okupansi jendela, bukan murni keacakan port.
- Klaim yang dapat dipertahankan: konfirmasi flow-level berbasis
  kenaikan entropy port adalah analog yang masuk akal untuk flood
  bervolume besar pada agregat flow, dengan FPR benign 0% pada subset
  ini; bukan pengganti konfirmasi packet-level dan belum teruji pada
  trafik benign bervolume besar.

## Rekomendasi untuk naskah

Layak masuk:
1. **Non-oracle sebagai hasil utama mitigasi** (loss high 3,90–4,36%,
   flash 0,46%), angka oracle dilabeli batas atas pemisahan sempurna
   atau dipindah jadi pembanding. Abstrak/kesimpulan menyesuaikan.
2. **Flash satu port sebagai batas terukur** (confirm palsu 100%,
   loss 52,99% bila rate limiting aktif; reroute-only aman) — mengubah
   keterbatasan yang diakui menjadi hasil, dan memotivasi kehati-hatian
   aktivasi rate limiting.
3. **ICMP sah**: aman ≤5%, gagal pada 15%; nyatakan syarat baseline di
   bawah ambang dan usulkan ambang adaptif sebagai future work.
4. **CIC flow**: laporkan analog kenaikan entropy port dengan batas
   volume jendela dan konfounding okupansi; jangan klaim validasi
   konfirmasi secara umum.

Klaim yang harus dilemahkan:
- "Loss 1,07–1,34%" → batas atas oracle; angka operasional non-oracle
  3,90–4,36% (high) dan 2,76–3,74% (medium).
- "0% flash-crowd alarm" → hanya untuk flash multi-port dan baseline
  ICMP sah di bawah ambang; flash satu port dan ICMP sah 15%
  terkonfirmasi palsu 100%.
- Konfirmasi port-entropy → mekanisme packet-level; analog flow-level
  berarah terbalik dan hanya terbukti pada jendela bervolume besar.

Keterbatasan eksperimen ini: simulator agregat sintetis yang sama
(bukan packet-level/Mininet), fraksi sah ke destinasi dominan memakai
nilai harapan generator, cap proporsional asumsi FIFO, ICMP sah hanya
label protokol pada agregat yang sama, subset CIC mirror dengan
kalibrasi benign tipis (61 jendela) dan tanpa benign bervolume besar.
