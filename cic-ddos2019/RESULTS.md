# RESULTS — validasi CIC-DDoS2019 (subset mirror, 2026-12-25)

## Provenance dan lisensi

- User menunjuk mirror Kaggle `dhoogla/cicddos2019`
  (https://www.kaggle.com/datasets/dhoogla/cicddos2019). Halaman Kaggle
  menampilkan lisensi **CC BY-NC-SA 4.0**, pemilik Laurens D'hooge, kredit
  ke penulis asli. Unduhan kagglehub dari mesin Muse gagal karena proxy
  mesin memblokir kaggle.com/api.kaggle.com (404/disconnect terverifikasi
  2026-12-25), jadi file yang sama (CSV CICFlowMeter per serangan
  01-12/03-11) diambil dari mirror Hugging Face
  `baalajimaestro/CICDDoS2019` (tanpa lisensi tercantum di kartunya).
- Dataset asli: CIC-DDoS2019, Canadian Institute for Cybersecurity (CIC),
  University of New Brunswick. Lisensi resmi CIC: boleh redistribusi/
  republish/mirror dalam bentuk apa pun, wajib sitasi dataset dan paper:
  Sharafaldin, Lashkari, Hakak & Ghorbani, "Developing Realistic
  Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy",
  ICCST 2019, DOI 10.1109/CCST.2019.8888419.
- Checksum mirror tidak dapat diverifikasi terhadap sumber resmi (UNB
  tidak menerbitkan checksum); SHA-256 lokal di data/SHA256SUMS.txt.

## Subset terunduh di mesin Muse (1,14 GB, 2.870.145 flow)

| File | Ukuran | Baris | Label |
|---|---:|---:|---|
| 03-11/Portmap.csv | 75 MB | 191.694 | Portmap 186.960, BENIGN 4.734 |
| 03-11/UDPLag.csv | 305 MB | 725.165 | Syn 606.749, UDP 112.475, BENIGN 4.068, UDPLag 1.873 |
| 01-12/Syn.csv | 608 MB | 1.582.681 | Syn 1.582.289, BENIGN 392 |
| 01-12/UDPLag.csv | 151 MB | 370.605 | UDP-lag 366.461, BENIGN 3.705, WebDDoS 439 |

88 kolom termasuk Source IP, Source Port, Destination IP,
Destination Port, Protocol, Timestamp (ISO), Label. Metadata lengkap,
jadi validasi detektor dua tahap per jendela waktu bisa dilakukan.
Dst IP terkonsentrasi ke server korban (97,3–99,96% flow per file).

## Metode analisis

Jendela 5 detik dari timestamp mulai flow. `analyze_cic.py`: threshold
statis dua sisi + EWMA per fitur entropy, kalibrasi jendela benign murni
per file. `two_stage_cic.py`: detektor paper persis — waspada bila
H_dst_ip < median benign − 3·1,4826·MAD (ambang 1,103 bit; median benign
2,483), konfirmasi bila H_dst_port TCP/UDP < 0,180 bit (median benign
1,907) atau fraksi flow ICMP > 10%. Kalibrasi gabungan 61 jendela
benign murni ≥10 flow dari seluruh subset; evaluasi jendela serangan
dominan ≥50% dan 182 jendela benign murni.

## Hasil nyata (jujur, termasuk negatif)

Tahap waspada (runtuhnya entropy IP tujuan) bekerja sebagian:
detection rate jendela serangan Syn 98,6% (70 jendela), Portmap 72,2%,
UDP-lag 64,9%, WebDDoS 64,0%, UDP 45,9%, UDPLag 40,7%; tetapi FPR
jendela benign 44,5% — didorong jendela benign kecil (<10 flow).
Pada jendela benign ≥10 flow FPR waspada turun ke 3,3% (61 jendela),
dan pada jendela serangan ≥50 flow detection waspada Syn/Portmap
100%, UDP-lag 88,0%, UDP 80,8%.

Tahap konfirmasi entropy port GAGAL pada data flow CIC: detection
two-stage hanya 2,9–32,4% per serangan. Sebabnya terukur: entropy
port tujuan pada jendela serangan justru NAIK, bukan runtuh (median
H_dst_port Syn 14,29 bit, UDP-lag 3,91, UDP 2,47 vs benign 1,91),
karena record flow CICFlowMeter serangan menyebar ke port tujuan acak,
berbeda dengan model paket simulator paper di mana flood terkonsentrasi
ke port layanan korban. Fraksi ICMP ≈ 0 di subset ini (tidak ada
serangan ICMP), jadi jalur konfirmasi ICMP tidak teruji di sini.

`analyze_cic.py` (threshold dua sisi/EWMA multi-fitur) memberi
detection statis 35,6–95,5% dengan FPR benign 26,9–78,3% per file;
EWMA detection 2,5–68,2% dengan FPR 0–23,4%. Kalibrasi benign per
file sangat tipis (0–50 jendela; Syn.csv 01-12 tidak punya jendela
benign murni sama sekali) sehingga angka per file tidak andal.

## Kesimpulan untuk paper

CIC-DDoS2019 memvalidasi arah tahap waspada (entropy IP tujuan runtuh
saat flood ke satu korban) tetapi TIDAK memvalidasi konfirmasi
entropy port sebagaimana didefinisikan pada model paket simulator;
pada agregat flow, tanda entropy port berbalik. Ini keterbatasan
transfer flow-vs-paket yang harus dinyatakan apa adanya bila hasil
ini masuk naskah, bukan disembunyikan. Mitigasi (rate limiting/
rerouting) tetap tidak tervalidasi dataset ini.

## Yang ter-push ke repo

Script unduh/analisis, laporan ini, tabel ringkasan, dan subset
representatif utuh 03-11/Portmap.csv terbagi 16 bagian CSV
(data/03-11/Portmap_part00–15.csv, gabung dengan cat). File subset
lain (total 1,14 GB) tidak di-push karena batas ukuran unggah;
script download_cic.py mengambilnya dari mirror.
