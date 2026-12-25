# Jalur CIC-DDoS2019 — paket eksperimen SDWAN_RESTI

Paper: "Entropy-based DDoS detection and mitigation for SD-WAN traffic
management" (entropy threshold detection, rate limiting, traffic rerouting).
Folder ini adalah jalur validasi deteksi entropy pada dataset publik
CIC-DDoS2019. Detail akses/lisensi/keputusan: [ACCESS.md](ACCESS.md).

## Status (2026-12-25) — subset mirror terunduh dan dianalisis

Atas instruksi user, subset CIC-DDoS2019 diambil dari mirror (Kaggle
dhoogla/cicddos2019 terhalang proxy mesin; file sama dari mirror
Hugging Face baalajimaestro/CICDDoS2019), dianalisis, dan hasilnya di
RESULTS.md: tahap waspada entropy IP tujuan tertransfer sebagian,
konfirmasi entropy port tidak tertransfer ke record flow CIC.
Portmap.csv utuh ada di data/03-11/ terbagi 17 bagian (part00 sebagai 00a/00b, gabung dengan cat Portmap_part*.csv); file subset
lain diambil dengan download_cic.py. Catatan status lama di bawah
tetap dipertahankan sebagai riwayat akses resmi.

## Status lama (2026-12-24)

**Terhalang formulir akses resmi — belum ada data, belum ada hasil deteksi.**

- Jalur resmi UNB CIC → cicresearch.ca mensyaratkan formulir identitas
  (First/Last Name, Email, Organization/Company, Job Title, Country).
  Formulir tidak diisi atas nama user, tidak ada akun dibuat, dan gerbangnya
  tidak diakali lewat direct-link/mirror pihak ketiga.
- AWS Open Data publik yang ada adalah CSE-CIC-IDS2018 (bucket S3
  `cse-cic-ids2018`, tanpa akun) — dataset berbeda, bukan CIC-DDoS2019;
  tidak dipakai tanpa keputusan eksplisit user/parent.
- Lisensi CIC: boleh redistribusi/mirror, wajib sitasi dataset + paper
  Sharafaldin et al., ICCST 2019 (DOI 10.1109/CCST.2019.8888419).
- Disk saat cek: 143 GB bebas — bukan kendala.

Yang menunggu user: isi formulir resmi lalu unduh **satu** arsip CSV saja
(`CSV-03-11.zip`; bila per-file tersedia cukup `UDP.csv` + `Syn.csv` 03-11,
opsional `UDPLag.csv`) ke `data/` folder ini. Langkah persis: ACCESS.md §6.
Jangan unduh PCAP (~150 GB) dan jangan unduh kedua hari sekaligus
(seluruh CSV ~31 GB ter-ekstrak; target subset simpanan <2 GB).

## Yang sudah disiapkan

- `ACCESS.md` — jalur resmi, lisensi/atribusi, isi & jadwal serangan,
  ukuran penuh vs subset (angka ukuran dari sumber sekunder, dilabeli),
  keputusan tidak mengunduh + alasannya, langkah unduh untuk user.
- `analyze_cic.py` — skrip validasi siap jalan (CPU, pandas chunking):
  agregasi jendela 5 detik (dapat diubah), Shannon entropy src/dst IP dan
  src/dst port, flow/packet rate; threshold statis dua sisi dari jendela
  benign murni saja (persentil 0,5/99,5 dan median ± 5·sigma-MAD, diambil
  yang lebih lebar) vs threshold adaptif EWMA (alpha 0,05, 3 sigma, update
  hanya saat tidak alarm); keluaran `cic_summary.csv` (detection rate per
  serangan, FPR benign, detection delay), `cic_windows.csv` (audit per
  jendela), dan figur PNG entropy time series per file.
  Logika skrip sudah diuji pada fixture sintetis kecil di /tmp (hasil uji
  dibuang, **bukan** hasil CIC-DDoS2019 dan tidak boleh dikutip sebagai hasil).
- `run_log.txt` — catatan cek akses run ini.
- `data/` — kosong, menunggu subset resmi dari user (lihat `data/README.md`).

## Cara rerun (setelah data resmi ada di data/)

```bash
cd ~/workspace/sdwan-resti-experiments/cic-ddos2019
# catat ukuran + checksum subset yang diterima
ls -lh data/ && sha256sum data/* | tee data/SHA256SUMS.txt
# ekstrak hanya CSV yang perlu bila berbentuk zip, lalu:
python3 analyze_cic.py data/03-11/UDP.csv data/03-11/Syn.csv \
    --window 5 --outdir . 2>&1 | tee run_log.txt
```

Sesuaikan path dengan struktur hasil ekstrak sebenarnya. Periksa dulu keluaran
inspeksi skema di awal log (kolom, rentang timestamp, distribusi label,
konsentrasi dst IP) sebelum mengutip angka apa pun ke paper.

## Keterbatasan (wajib dinyatakan di paper bila hasil jalur ini dipakai)

- **Flow-based, bukan paket/topologi SD-WAN**: CSV adalah agregat flow
  CICFlowMeter-V3 dari testbed kampus (1 server korban, 4 PC, 1 firewall),
  bukan trafik antar-cabang SD-WAN dan tanpa konsep path/link WAN. Jalur ini
  memvalidasi komponen *deteksi entropy* saja; rate limiting dan rerouting
  tidak bisa divalidasi dari dataset ini (itu jalur simulator/Mininet).
- **Dst IP terkonsentrasi**: korban praktis satu server (192.168.50.1/.4),
  sehingga entropy dst IP diperkirakan jenuh/rendah pada benign maupun
  serangan; fitur informatif yang diharapkan adalah entropy src IP / src port /
  dst port dan flow rate. Ini harus dibuktikan dari statistik benign vs
  serangan di data asli, lalu fitur yang jenuh dilaporkan apa adanya.
- **Label per flow dari jadwal serangan**, bukan ground truth per paket;
  flow benign tetap mengalir selama serangan, dan timestamp flow adalah waktu
  mulai flow menurut CICFlowMeter — detection delay karena itu aproksimasi
  setingkat resolusi jendela (5 detik), bukan delay deteksi real-time.
- **Imbalans ekstrem**: flow serangan jauh mendominasi flow benign pada file
  serangan; jendela benign murni untuk kalibrasi bisa sedikit — skrip
  memperingatkan bila <10 jendela, dan FPR yang dilaporkan bersifat in-sample
  terhadap jendela kalibrasi yang sama (optimistis). Bila memungkinkan,
  pisahkan benign kalibrasi vs evaluasi (mis. hari/file berbeda) sebelum
  angka final masuk paper.
- **Threshold dari benign saja** (bukan tuning ke serangan) — disengaja agar
  detection rate tidak overfit; konsekuensinya sebagian serangan bervolume
  rendah (mis. WebDDoS/UDP-Lag) mungkin tidak terdeteksi, dan itu hasil yang
  sah untuk dilaporkan.
- Ukuran file/checksum resmi tidak diterbitkan di halaman UNB; checksum yang
  dicatat nanti adalah SHA-256 lokal untuk reproduksibilitas, bukan verifikasi
  keaslian terhadap sumber.
