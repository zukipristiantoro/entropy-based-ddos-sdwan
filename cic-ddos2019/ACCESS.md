# ACCESS — CIC-DDoS2019 (jalur dataset publik, paper SDWAN_RESTI)

Dicek: 2026-12-24 23:24 WIB. Ruang disk saat cek: 143 GB bebas dari 150 GB (`df -h`) — disk bukan kendala; kendalanya adalah formulir akses resmi (lihat Keputusan).

## 1. Jalur akses resmi

### 1a. UNB Canadian Institute for Cybersecurity (sumber resmi dataset)
- Halaman dataset: https://www.unb.ca/cic/datasets/ddos-2019.html
  ("DDoS evaluation dataset (CIC-DDoS2019)")
- Tautan "Download this dataset" di halaman itu mengarah ke:
  http://cicresearch.ca//CICDataset/CICDDoS2019/
- Halaman unduhan tersebut adalah **formulir** ("CIC DATASET DOWNLOAD FORM"),
  bukan daftar file publik. Kolom yang diminta persis:
  **First Name, Last Name, Email, Organization/Company, Job Title, Country**.
- Disclaimer di formulir: informasi hanya untuk keperluan statistik internal CIC
  dan tidak akan diungkapkan.
- Jadi: unduhan resmi **butuh pengisian formulir identitas** (bukan akun/password,
  sejauh yang terlihat sebelum submit; isi sesudah submit — apakah langsung ke
  daftar file atau lewat email — tidak diverifikasi karena formulir tidak diisi).

### 1b. AWS Open Data / S3 publik
- Dataset CIC yang tersedia publik tanpa akun di AWS adalah **CSE-CIC-IDS2018**,
  dataset yang **berbeda** (bukan CIC-DDoS2019):
  - AWS Marketplace (Open Data): https://aws.amazon.com/marketplace/pp/prodview-qkyroawpr2aw6
  - Bucket S3 publik: `arn:aws:s3:::cse-cic-ids2018`, region `ca-central-1`,
    akses tanpa akun AWS: `aws s3 ls --no-sign-request s3://cse-cic-ids2018/`
  - Halaman UNB-nya: https://www.unb.ca/cic/datasets/ids-2018.html
- Pencarian di AWS Registry of Open Data untuk CIC-DDoS2019 tidak menemukan
  entri/bucket resmi CIC-DDoS2019. Kesimpulan: **tidak ada jalur S3 publik resmi
  untuk CIC-DDoS2019** yang ditemukan pada cek ini; yang publik di AWS adalah
  CSE-CIC-IDS2018. Dataset itu tidak dipakai di jalur ini karena tugasnya spesifik
  CIC-DDoS2019 (mengganti dataset = keputusan user/parent, bukan diam-diam).

### 1c. Mirror pihak ketiga (diketahui ada, TIDAK dipakai)
Lisensi CIC memang mengizinkan redistribusi/mirror dengan sitasi (lihat §2), dan
mirror CSV CIC-DDoS2019 memang beredar (mis. Kaggle, Hugging Face). Jalur ini
**tidak** mengambil dari mirror dan **tidak** memakai tautan unduh langsung yang
beredar di blog/repo pihak ketiga, karena:
1. Aturan tugas: bila akses resmi butuh formulir user, berhenti dan laporkan —
   bukan mengakali gerbang formulir lewat jalur belakang/mirror.
2. Provenans dan checksum mirror tidak bisa diverifikasi terhadap sumber resmi
   (sumber resmi tidak menerbitkan checksum yang ditemukan pada cek ini).
3. Kaggle umumnya butuh akun; itu juga di luar izin tugas.

## 2. Lisensi / atribusi (dari halaman resmi UNB)

> "You may redistribute, republish and mirror the CICDDoS2019 dataset in any form.
> However, any use or redistribution of the data must include a citation to the
> CICDDoS2019 dataset and related published paper."

Paper yang wajib disitasi:
Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak, and Ali A. Ghorbani,
"Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and
Taxonomy", IEEE 53rd International Carnahan Conference on Security Technology
(ICCST), Chennai, India, 2019. DOI: 10.1109/CCST.2019.8888419
(DOI terkonfirmasi dari hasil pencarian sitasi paper tersebut; halaman UNB
menyebut judul/venue/tahun yang sama dan menautkan ke IEEE Xplore.)

Untuk paper SDWAN_RESTI: cantumkan sitasi dataset + paper di atas di bagian
dataset/acknowledgement mana pun hasil CIC-DDoS2019 dilaporkan.

## 3. Isi dataset (dari halaman resmi UNB)

- Berisi trafik benign + serangan DDoS modern; PCAP mentah **dan** CSV hasil
  CICFlowMeter-V3 dengan flow berlabel berdasarkan timestamp, src/dst IP,
  src/dst port, protokol, dan jenis serangan; >80 fitur flow per CSV.
- Background benign: profil perilaku 25 user (HTTP, HTTPS, FTP, SSH, email).
- Testbed korban: 1 web server Ubuntu 16.04 (192.168.50.1 hari pertama /
  192.168.50.4 hari kedua), firewall Fortinet 205.174.165.81, 4 PC.
  → dst IP sangat terkonsentrasi ke server korban; entropy dst IP diperkirakan
  jenuh/rendah baik saat benign maupun serangan (harus dibuktikan dari data
  setelah unduh, bukan diasumsikan di paper).
- Serangan hari pertama (jam di halaman UNB): PortMap 9:43–9:51, NetBIOS
  10:00–10:09, LDAP 10:21–10:30, MSSQL 10:33–10:42, UDP 10:53–11:03,
  UDP-Lag 11:14–11:24, SYN 11:28–17:35.
- Serangan hari kedua: NTP 10:35–10:45, DNS 10:52–11:05, LDAP 11:22–11:32,
  MSSQL 11:36–11:45, NetBIOS 11:50–12:00, SNMP 12:12–12:23, SSDP 12:27–12:37,
  UDP 12:45–13:09, UDP-Lag 13:11–13:15, WebDDoS 13:18–13:29, SYN 13:29–13:34,
  TFTP 13:35–17:15.
- Struktur file CSV yang umum dilaporkan (per hari, per serangan):
  folder `01-12/` (11 file: DrDoS_DNS, DrDoS_LDAP, DrDoS_MSSQL, DrDoS_NTP,
  DrDoS_NetBIOS, DrDoS_SNMP, DrDoS_SSDP, DrDoS_UDP, Syn, TFTP, UDPLag) dan
  folder `03-11/` (7 file: LDAP, MSSQL, NetBIOS, Portmap, Syn, UDP, UDPLag),
  diarsipkan sebagai `CSV-01-12.zip` dan `CSV-03-11.zip`.
  Catatan: pemetaan persis folder↔hari pertama/kedua dan isi tiap file
  (tiap file serangan juga memuat flow benign pada rentang waktunya) **wajib
  diverifikasi dari file hasil unduhan**, bukan dari ingatan/literatur.

## 4. Ukuran: dataset penuh vs subset yang dibutuhkan

Angka ukuran di bawah ini dari sumber sekunder (listing mirror/tabel survei),
**bukan** dari halaman resmi (halaman resmi tidak mencantumkan ukuran file);
labeli apa adanya bila dikutip:

- PCAP penuh: orde ~150 GB (tabel survei sekunder) — **tidak akan diunduh**.
- Seluruh CSV ter-ekstrak: ~31 GB (listing mirror Kaggle, 18 file).
  Contoh ukuran CSV per serangan (01-12, listing mirror yang sama):
  TFTP.csv 9,3 GB; DrDoS_DNS.csv 2,13 GB; DrDoS_SNMP.csv 2,17 GB;
  DrDoS_MSSQL.csv 1,89 GB; DrDoS_NetBIOS.csv 1,7 GB; DrDoS_UDP.csv 1,51 GB;
  DrDoS_SSDP.csv 1,25 GB; DrDoS_LDAP.csv 917 MB; DrDoS_NTP.csv 645 MB;
  Syn.csv 637 MB; UDPLag.csv 158 MB.
- Arsip `CSV-01-12.zip`: ~2,17 GB (listing IEEE DataPort, sekunder).
  Ukuran `CSV-03-11.zip` tidak terkonfirmasi dari sumber resmi pada cek ini.

Subset yang direncanakan untuk validasi entropy paper ini (target total <2 GB,
ideal jauh lebih kecil; hanya CSV, bukan PCAP):
1. Prioritas 1 — file per serangan yang relevan dengan metode paper
   (UDP flood, SYN flood, + benign di dalamnya), hari mana pun yang tersedia
   per-file sesudah formulir: `UDP.csv`/`DrDoS_UDP.csv`, `Syn.csv`, dan
   opsional `UDPLag.csv` (paling kecil). Perhatikan: `DrDoS_UDP.csv` 01-12
   sendirian ~1,51 GB ter-ekstrak, jadi utamakan file hari 03-11 bila tersedia
   per-file, atau terima arsip hariannya lalu ekstrak hanya file yang perlu.
2. Bila sesudah formulir hanya tersedia arsip per hari: unduh **satu** arsip CSV
   saja — `CSV-03-11.zip` dulu (memuat UDP + Syn + UDPLag; hari dengan SYN
   singkat 13:29–13:34 dan UDP 12:45–13:09 menurut jadwal hari kedua UNB —
   pemetaan folder↔jadwal tetap diverifikasi dari timestamp di dalam CSV).
   Jangan unduh `CSV-01-12.zip` sekaligus kecuali hasil 03-11 tidak cukup,
   dan jangan pernah unduh PCAP.
3. Sesudah unduh: catat nama file, ukuran byte persis, dan SHA-256 lokal
   (sumber resmi tidak menerbitkan checksum yang ditemukan; checksum lokal
   untuk reproduksibilitas internal, bukan verifikasi keaslian).
   Simpan subset terpilih di `data/` folder ini, total simpanan <2 GB;
   file CSV raksasa yang tidak dipakai dihapus dari workspace setelah
   agregasi, dengan catatan lokasi/ukuran/checksum di README.

## 5. Keputusan

**TIDAK MENGUNDUH pada run ini.** Alasan: satu-satunya jalur resmi
CIC-DDoS2019 (UNB → cicresearch.ca) mensyaratkan formulir identitas
(First/Last Name, Email, Organization/Company, Job Title, Country), dan aturan
tugas melarang mengisi formulir atas nama user / membuat akun / mengakali
gerbangnya. Tidak ada bucket S3 publik resmi untuk CIC-DDoS2019 (yang ada di
AWS adalah CSE-CIC-IDS2018, dataset berbeda). Karena itu belum ada data,
belum ada angka deteksi, dan tidak ada hasil yang dikarang.

## 6. Langkah persis bila user mengunduh sendiri (±5 menit + waktu unduh)

1. Buka https://www.unb.ca/cic/datasets/ddos-2019.html → klik
   "Download this dataset" (atau langsung http://cicresearch.ca//CICDataset/CICDDoS2019/).
2. Isi formulir dengan data Anda sendiri: First Name, Last Name, Email,
   Organization/Company, Job Title, Country → submit.
3. Di halaman sesudah submit, masuk ke folder **CSVs** (bukan PCAPs).
   Unduh hanya satu arsip dulu: **`CSV-03-11.zip`** (bila per-file tersedia,
   cukup `UDP.csv` + `Syn.csv` dari 03-11, opsional `UDPLag.csv`).
   Jangan unduh PCAP dan jangan unduh kedua hari sekaligus.
4. Letakkan file hasil unduhan apa adanya (jangan rename) di:
   `~/workspace/sdwan-resti-experiments/cic-ddos2019/data/`
   lalu beri tahu Muse nama file + ukurannya. Muse akan mencatat SHA-256,
   mengekstrak hanya CSV yang perlu, dan menjalankan `analyze_cic.py`
   yang sudah disiapkan di folder ini.
5. Bila sesudah submit ternyata diarahkan ke email/tautan unduh berjangka,
   teruskan info itu (tanpa password apa pun) agar langkahnya disesuaikan.

Alternatif yang butuh keputusan eksplisit user/parent (tidak dilakukan diam-diam):
memakai CSE-CIC-IDS2018 dari S3 publik AWS (tanpa formulir, ada skenario DDoS,
tetapi bukan CIC-DDoS2019 dan label/serangannya berbeda), atau mengizinkan
pengambilan dari mirror pihak ketiga yang diizinkan lisensi CIC dengan sitasi.

## 7. Pembaruan 2026-12-25 — mirror dipakai atas instruksi user

User menunjuk mirror Kaggle `dhoogla/cicddos2019` (lisensi halaman
Kaggle CC BY-NC-SA 4.0) dan menginstruksikan dataset diambil, dianalisis,
dan di-push ke repo entropy-based-ddos-sdwan. kagglehub terpasang di
venv terisolasi, tetapi unduhan gagal: proxy mesin memblokir
kaggle.com/api.kaggle.com (404/disconnect, terverifikasi). File CSV
per serangan yang sama diambil dari mirror Hugging Face
`baalajimaestro/CICDDoS2019` (tanpa lisensi tercantum). Subset 4 file
1,14 GB terunduh ke data/, dianalisis dengan analyze_cic.py dan
two_stage_cic.py; hasil dan keterbatasannya di RESULTS.md. Provenance
dan sitasi wajib Sharafaldin et al. 2019 (DOI 10.1109/CCST.2019.8888419)
tetap dicantumkan di semua keluaran.
