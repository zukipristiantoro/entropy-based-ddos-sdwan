# Laporan Paket Eksperimen SDWAN_RESTI

Paper: "Entropy-based DDoS detection and mitigation for SD-WAN traffic management"
Tanggal: 24 Desember 2026 (WIB)
Status naskah: Google Doc "SDWAN_RESTI_template" TIDAK diedit pada tahap ini.
Hasil di bawah dilaporkan dulu untuk persetujuan user sebelum masuk naskah
(aturan plan-first).

User memilih semua jalur sekaligus: (1) hybrid CIC-DDoS2019 + simulasi
mitigasi, (2) script Mininet untuk laptop/VPS user, (3) simulator Python +
dataset sintetik di mesin Muse, (4) Colab Tesla T4 hanya bila perlu,
(5) mempelajari file Scopus AI Deep Research yang diunggah.

## Ringkasan status per jalur

| Jalur | Status | Hasil |
|---|---|---|
| Simulator Python + dataset sintetik | SELESAI, dijalankan nyata | 528 run, dataset 63.360 baris, tabel + 3 figur |
| Script Mininet | SELESAI dibuat, BELUM teruji end-to-end | 14 file, cek sintaks OK, menunggu run di mesin user |
| CIC-DDoS2019 | TERHALANG formulir resmi | Belum ada data/hasil deteksi; skrip analisis siap |
| Review Scopus + referensi | SELESAI | 32 kandidat terverifikasi DOI di Crossref |
| Colab Tesla T4 | TIDAK dipakai | Semua beban CPU-bound; run simulator ±9 detik di CPU |

## 1. Simulator Python + dataset sintetik (hasil nyata)

Desain: 1 kantor cabang ke HQ lewat 3 link WAN (MPLS, broadband, LTE)
dengan bandwidth/latency/loss berbeda dan antrian per link; kapasitas
agregat 350 Mbps, total trafik ditawarkan maksimum ±258 Mbps (dalam
rentang 100 Mbps-1 Gbps yang disebut naskah asli). Generator trafik per
jendela 1 detik: normal, flash crowd sah, UDP flood, SYN flood, ICMP flood
beberapa intensitas. Deteksi Shannon entropy dst IP per jendela, threshold
statis vs adaptif EWMA (baseline - k*sigma, freeze-on-alarm). Mitigasi
rate limiting + rerouting QoS-aware. Ablasi 4 kondisi (none, rate_limit,
reroute, combined), 11 skenario, 12 seed per kondisi = 528 run.

### Hasil utama (mean 12 seed, fase event)

Ablasi serangan intensitas tinggi, tanpa mitigasi -> gabungan:

- UDP high: packet loss sah 54,83% -> 1,07%; throughput sah
  26,06 -> 57,16 Mbps; latensi 80,0 -> 25,1 ms.
- SYN high: loss 71,56% -> 1,34%; throughput 16,42 -> 57,00 Mbps;
  latensi 80,0 -> 26,9 ms.
- ICMP high: loss 61,17% -> 1,17%; throughput 22,41 -> 57,10 Mbps;
  latensi 80,0 -> 25,1 ms.
- Combined vs none signifikan di ketiganya (Wilcoxon berpasangan per seed,
  p = 0,0005 untuk loss/throughput/latensi; 99 uji di stats_tests.csv).

Nuansa jujur:

- Rate limiting saja latensinya lebih rendah dari combined (11,3 vs
  25,1 ms) karena rerouting memindah trafik ke link lebih lambat;
  combined unggul saat rate limiting saja tidak cukup (SYN high: loss
  rate_limit 10,28% -> combined 1,34%). Cap rate limit berbasis Mbps
  tidak cukup untuk SYN flood paket kecil; perlu cap pps juga.
- Serangan intensitas rendah: combined sedikit lebih buruk dari none
  (loss 0,15% vs 0,04%) akibat rerouting ke LTE yang lossy.
- Kondisi normal: combined ≈ none (loss 0,015% vs 0,010%, p ≈ 0,10).

Deteksi statis vs EWMA:

- Detection rate rata-rata 9 skenario serangan: EWMA 100% vs statis
  77,2% (statis melewatkan UDP low dan ICMP low).
- False positive rate jendela normal: EWMA 0,4%, statis 0%.
- Flash crowd: KEDUANYA alarm 100% — entropy dst IP saja tidak bisa
  membedakan flash crowd sah dari serangan. Combined saat flash crowd
  jauh lebih buruk dari none (loss 51,65% vs 20,54%; throughput
  61,38 vs 99,99 Mbps) karena rate limiting memotong trafik sah;
  reroute saja terbaik (loss 0,51%, throughput 125,87 Mbps). Kandidat
  pembeda dari dataset: entropy port tetap normal saat flash crowd
  (±3,93 bit) tetapi runtuh saat serangan (0,68-2,99 bit) — usulan
  perbaikan/future work, belum diuji sebagai detektor.
- Detection time EWMA 0 detik (jendela pertama) di semua serangan/seed —
  batas atas optimistis khas model jendela 1 detik.

Transparansi: run awal memperbarui baseline EWMA saat serangan sehingga
alarm berhenti setelah ±3 jendela (detection rate ±4,4%); diperbaiki
dengan freeze-on-alarm tanpa mengubah alpha/k/threshold, lalu rerun.
Kedua run tercatat di simulator/run_log.txt. Tidak ada tuning lain
setelah melihat hasil.

Keterbatasan: dataset sintetik agregat per jendela 1 detik, bukan
Mininet/Wireshark; tanpa dinamika TCP/jitter per paket; latensi estimasi
propagasi + antrian (jenuh 80 ms di MPLS); entropy normal sangat stabil
sehingga detection rate 100% adalah batas atas; serangan satu korban/
satu port/laju konstan; mitigasi ideal (identifikasi IP dominan
sempurna, rerouting seketika); flash crowd dimodelkan ekstrem.

Deliverables: simulator/ (sdwan_sim.py, run_experiments.py,
dataset_synthetic.csv 63.360 x 20 berlabel ±15 MB, summary_tables.csv,
stats_tests.csv, figures/fig1-fig3 PNG 300 dpi, README.md, run_log.txt).

## 2. Paket Mininet (siap jalan di mesin user, belum teruji)

14 file di mininet/: config.py, topology.py + flows.py (c1-c3 sah,
a1-a2 penyerang, srv/srv2/srv3 HQ; s1/s2 OVS fail-mode secure, flow
eksplisit tanpa Ryu; WAN MPLS 100 Mbps/5 ms, broadband 50/20 ms,
LTE 20/40 ms — penskalaan turun dari klaim 100 Mbps-1 Gbps dicatat
eksplisit untuk ditulis apa adanya di Methods), scenarios/ (normal,
flash_crowd, udp/syn/icmp flood hping3, trafik sah latar iperf3),
detector.py (entropy dari ovs-ofctl dump-flows, statis + EWMA),
mitigation.py (tc ingress police + rerouting QoS-aware, ablasi 4 mode),
run_all.sh (matriks skenario x ablasi, REPS=3 ±45 menit), analyze_logs.py
(summary.csv 15 kolom), README.md (instalasi apt, smoke test, keamanan
hping3 hanya di Mininet lokal, format log kirim balik, troubleshooting).

Verifikasi di mesin ini: py_compile 11 file OK, bash -n OK, dry-run
mitigasi OK, unit test entropi/EWMA/parser OK, analyze_logs pada data
sintetis OK. BELUM teruji: pembangunan topologi/port OVS, konektivitas
end-to-end, rate hping3, parsing dump-flows versi OVS user, tc police
vs qdisc TCLink, rerouting saat alarm, orkestrasi penuh, kalibrasi
ambang. Daftar lengkap di mininet/README.md.

Cara user menjalankan (garis besar):

    sudo apt install -y mininet openvswitch-switch hping3 iperf3 tshark tcpdump python3 iproute2 iputils-ping
    sudo systemctl enable --now openvswitch-switch
    cd sdwan-resti-experiments/mininet
    sudo python3 topology.py --scenario udp_flood --mitigation combined \
        --baseline 15 --duration 20 --cooldown 5 --outdir results/smoke_udp_combined
    python3 analyze_logs.py results/smoke_udp_combined
    sudo ./run_all.sh

Lalu kirim balik folder results/<timestamp>/ untuk dianalisis.

## 3. CIC-DDoS2019 (terhalang formulir, belum ada hasil)

Akses resmi UNB (unb.ca/cic/datasets/ddos-2019.html) menautkan unduhan ke
formulir identitas di cicresearch.ca (nama, email, organisasi, jabatan,
negara). Formulir TIDAK diisi atas nama user dan gerbang tidak diakali
lewat mirror. AWS Open Data hanya menyediakan CSE-CIC-IDS2018 (dataset
berbeda) secara publik; tidak dipakai diam-diam. Lisensi CIC: boleh
redistribusi/mirror, wajib sitasi Sharafaldin et al., ICCST 2019,
DOI 10.1109/CCST.2019.8888419.

Subset terunduh: tidak ada. Rencana subset <2 GB: CSV-03-11.zip saja
(UDP+Syn+UDPLag), bukan PCAP (~150 GB) dan bukan kedua hari. Skrip
analyze_cic.py sudah siap (agregasi jendela 5 detik, entropy src/dst IP
dan port, threshold statis dari benign saja vs EWMA, detection rate/FPR/
detection delay) dan logikanya teruji pada fixture sintetis kecil
(bukan hasil dataset). Keterbatasan yang akan berlaku: flow-based
CICFlowMeter, bukan topologi SD-WAN; hanya memvalidasi deteksi, bukan
rate limiting/rerouting; dst IP terkonsentrasi ke satu server korban
sehingga entropy dst IP diperkirakan jenuh.

Yang dibutuhkan dari user (±5 menit): isi formulir resmi dengan data
sendiri, unduh CSV-03-11.zip, letakkan di cic-ddos2019/data/, beri tahu
nama file + ukurannya. Alternatif yang butuh keputusan eksplisit:
CSE-CIC-IDS2018 dari S3 publik, atau mirror pihak ketiga yang diizinkan
lisensi CIC. Detail di cic-ddos2019/ACCESS.md.

## 4. Review Scopus + kandidat referensi

File Scopus AI Deep Research (10 halaman, 24 Dec 2026, "DDoS detection
and mitigation in SD-WAN", 56 referensi tanpa DOI): entropy multi-fitur
dan dynamic/sliding-window threshold efektif; P4 data-plane; hybrid
ML/DL + entropy; mitigasi bertingkat berbasis severity dan dynamic path
selection/QoS; joint-entropy untuk flash crowd. Gap: validasi dunia
nyata kurang, trafik terenkripsi/skala besar, overhead controller,
evaluasi harus melampaui akurasi (FPR, recall, F1, detection latency).
Catatan kritis: mayoritas referensi sebenarnya SDN umum, bukan SD-WAN
enterprise; rate limiting, ablasi mitigasi, dan CIC-DDoS2019 tidak
dibahas di file; klaim angka file (">99%" dsb) tanpa konteks
dataset/baseline, tidak aman dikutip tanpa membaca paper asli.

32 kandidat referensi TERVERIFIKASI DOI di Crossref (2019-2026; 28 dari
2022-2026, 3 dari 2021, 1 paper dataset CIC-DDoS2019) — cukup membawa
6 referensi saat ini melewati minimum 25 template RESTI (perlu cek
duplikasi terhadap 6 yang sudah ada). Entri belum terverifikasi dicatat
terpisah dan tidak direkomendasikan (mis. Al-Ofeishat 2024 tidak ketemu
di Crossref; ref [25] penulis literal "null"; ref [14] bertahun 2027).
Tabel lengkap + usulan lokasi sitasi di scopus-review.md.

Posisi novelty yang defensible: bukan "entropy untuk DDoS" secara umum,
melainkan loop tertutup deteksi->mitigasi SD-WAN — adaptive EWMA
threshold memicu rate limiting + QoS-aware rerouting, dibuktikan ablasi
4 kondisi, uji false-positive flash crowd terpisah, metrik lengkap
(FPR/recall/F1, detection latency, QoS trafik legit, overhead).

## 5. Colab Tesla T4

Tidak dipakai. Simulator flow/entropy, agregasi CSV CIC, dan verifikasi
referensi semuanya CPU-bound; run simulator penuh ±9 detik di CPU mesin
ini. GPU tidak memberi keuntungan untuk beban ini. Colab baru relevan
bila nanti ada pelatihan model ML/DL pembanding berskala besar.

## Usulan masuk naskah (menunggu persetujuan user)

Siap masuk setelah user setuju:

- Methods: deskripsi simulator apa adanya (sintetik, jendela 1 detik,
  3 link WAN, parameter, seed), deteksi EWMA vs statis, mitigasi,
  ablasi, metrik. Klaim Mininet/Wireshark diganti/disesuaikan kecuali
  hasil Mininet user nanti masuk sebagai validasi packet-level.
- Results: tabel ablasi serangan high (loss/throughput/latency),
  figur fig1-fig3, perbandingan deteksi EWMA vs statis, dan temuan
  flash crowd sebagai keterbatasan + kandidat pembeda entropy port.
- Abstract: kalimat hasil berbasis angka nyata, mis. "Under high-rate
  UDP, SYN, and ICMP floods, the combined mitigation reduced legitimate
  packet loss from 54.8-71.6% to 1.1-1.3% and restored legitimate
  throughput to about 57 Mbps in simulation." (Angka final mengikuti
  tabel; jangan pakai klaim 85% lama.)
- References: pilih dari 32 kandidat terverifikasi sampai >=25 total,
  cek duplikasi terhadap 6 referensi lama, perbaiki ref [5]-[6] lama.
- Declarations: data/code availability bisa menunjuk arsip kode+dataset
  sintetik ini bila user setuju mempublikasikannya.

Belum siap / menunggu user:

1. CIC-DDoS2019: formulir resmi oleh user, atau keputusan alternatif
   CSE-CIC-IDS2018 / mirror berlisensi.
2. Mininet: run smoke test di laptop/VPS user, kirim results/ balik.
3. Keputusan: apakah temuan flash crowd (alarm 100%, combined merugikan)
   ditulis sebagai keterbatasan apa adanya (rekomendasi: ya) dan apakah
   detektor entropy port diuji sebagai perbaikan sebelum submit.
4. Afiliasi lengkap, corresponding author, isi Declarations, konfirmasi
   ejaan nama, penyisipan Figure 1 manual (dari laporan bangun naskah).

---

## Addendum 24 Desember 2026 (malam) — Uji detektor entropy port

User memilih: "Uji detektor entropy port dulu sebelum masuk naskah."
Paket di `port-entropy/` (README, kode, CSV, 2 figur 300 dpi).
Hasil lama di atas tidak diubah; modul baru mereplikasi simulator lama
persis (validasi selisih maksimum ~1e-15) sebelum menambah fitur.

Temuan kunci:

- Entropy port membedakan flash crowd dari UDP/SYN flood di semua
  intensitas (detection 100%, alarm flash crowd 0%, EWMA k=3
  dikalibrasi hanya dari trafik normal).
- **Artefak ICMP**: entropy port lama untuk ICMP flood berasal dari
  paket ICMP yang dimasukkan ke bin port 0, padahal ICMP tidak punya
  port. Dihitung jujur atas trafik TCP/UDP saja, detektor port/AND
  melewatkan seluruh ICMP flood (detection 0,3%). Angka naif 100%
  untuk ICMP tidak boleh masuk naskah.
- Varian terpilih menurut kriteria yang dinyatakan di muka (alarm
  flash crowd rendah tanpa mengorbankan detection): **detektor dua
  tahap** — waspada entropy IP memicu rerouting; konfirmasi entropy
  port TCP/UDP atau fraksi paket ICMP >10% memicu rate limiting.
  Detection 100% di 9 skenario serangan, alarm flash crowd 0%,
  FPR normal 0% (batas atas optimistis data sintetik).
- Konsekuensi mitigasi: flash crowd loss sah 51,65% (gabungan lama)
  -> 0,51% (dua tahap, throughput 125,87 Mbps, rate limiting tidak
  pernah aktif), Wilcoxon per seed p=0,0005; serangan high identik
  dengan gabungan lama (loss 1,07/1,34/1,17%). AND jujur tanpa tahap
  waspada berbahaya untuk ICMP (loss 59,98%).
- Sensitivitas k=3-5 dan ambang icmp_share 1-20% identik; k=2
  menaikkan alarm flash crowd ke 1,53%.
- Keterbatasan tetap: sintetik, baseline ICMP sah = 0, flash crowd
  satu port dan serangan port acak belum dimodelkan, validasi
  Mininet/CIC-DDoS2019 masih menunggu.

Rekomendasi: detektor dua tahap layak masuk naskah sebagai metode
final, dengan kalimat Methods/Results dan daftar keterbatasan di
`port-entropy/README.md`. Menunggu persetujuan user sebelum naskah
diedit.
