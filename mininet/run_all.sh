#!/usr/bin/env bash
# Orkestrasi matriks eksperimen: skenario x kondisi ablasi x pengulangan.
#
# Pemakaian:
#   sudo ./run_all.sh                      # matriks default, 3x pengulangan
#   sudo REPS=1 ./run_all.sh               # smoke test cepat (1x)
#   sudo SCENARIOS="udp_flood" MITIGATIONS="none combined" ./run_all.sh
#   sudo FULL_MATRIX=1 ./run_all.sh        # semua skenario x 4 ablasi
#
# Variabel lingkungan (semua opsional):
#   SCENARIOS      daftar skenario (default: 5 skenario)
#   MITIGATIONS    daftar ablasi untuk skenario serangan
#                  (default: none ratelimit reroute combined)
#   REPS           pengulangan per kombinasi (default 3; untuk paper 3-5)
#   BASELINE       detik fase baseline (default 15)
#   DURATION       detik fase serangan/skenario (default 30)
#   COOLDOWN       detik fase cooldown (default 10)
#   PPS            paket/detik per penyerang hping3 (default 20000)
#   DETECTOR_MODE  static | ewma | both (default ewma)
#   QOS_AWARE      1 (default) atau 0
#   RAND_SOURCE    1 untuk hping3 --rand-source (default 0)
#   FULL_MATRIX    1 = normal/flash_crowd juga x 4 ablasi; default-nya
#                  normal/flash_crowd hanya none+combined (ukur FP saja)
#
# Hasil: results/<timestamp>/<skenario>_<ablasi>_rep<N>/ + summary.csv
set -euo pipefail
cd "$(dirname "$0")"

# --- cek prasyarat -------------------------------------------------------
missing=()
for cmd in mn ovs-vsctl ovs-ofctl hping3 iperf3 python3 tc ping; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
done
if [ "${#missing[@]}" -gt 0 ]; then
    echo "Prasyarat belum terpasang: ${missing[*]}" >&2
    echo "Lihat README.md bagian Instalasi." >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "Jalankan dengan sudo: sudo ./run_all.sh" >&2
    exit 1
fi
if ! ovs-vsctl show >/dev/null 2>&1; then
    echo "Open vSwitch belum jalan. Coba: sudo systemctl start openvswitch-switch" >&2
    exit 1
fi

# --- parameter -----------------------------------------------------------
SCENARIOS="${SCENARIOS:-normal flash_crowd udp_flood syn_flood icmp_flood}"
MITIGATIONS="${MITIGATIONS:-none ratelimit reroute combined}"
REPS="${REPS:-3}"
BASELINE="${BASELINE:-15}"
DURATION="${DURATION:-30}"
COOLDOWN="${COOLDOWN:-10}"
PPS="${PPS:-20000}"
DETECTOR_MODE="${DETECTOR_MODE:-ewma}"
QOS_AWARE="${QOS_AWARE:-1}"
RAND_SOURCE="${RAND_SOURCE:-0}"
FULL_MATRIX="${FULL_MATRIX:-0}"

STAMP="$(date +%Y%m%d_%H%M%S)"
ROOT="results/${STAMP}"
mkdir -p "$ROOT"

# Hitung jumlah run untuk estimasi waktu
runs=0
for scenario in $SCENARIOS; do
    if [ "$FULL_MATRIX" = "1" ] || { [ "$scenario" != "normal" ] && [ "$scenario" != "flash_crowd" ]; }; then
        for _m in $MITIGATIONS; do runs=$((runs + REPS)); done
    else
        runs=$((runs + 2 * REPS))
    fi
done
per_run=$((BASELINE + DURATION + COOLDOWN + 10))
echo "Matriks: ${runs} run x ~${per_run} detik = ~$((runs * per_run / 60)) menit"
echo "Hasil di: ${ROOT}/"
echo

extra_args=()
[ "$QOS_AWARE" = "0" ] && extra_args+=("--no-qos-aware")
[ "$RAND_SOURCE" = "1" ] && extra_args+=("--rand-source")

# --- jalankan matriks ----------------------------------------------------
for scenario in $SCENARIOS; do
    if [ "$FULL_MATRIX" = "1" ] || { [ "$scenario" != "normal" ] && [ "$scenario" != "flash_crowd" ]; }; then
        mitigations="$MITIGATIONS"
    else
        mitigations="none combined"
    fi
    for mitigation in $mitigations; do
        for rep in $(seq 1 "$REPS"); do
            outdir="${ROOT}/${scenario}_${mitigation}_rep${rep}"
            echo "=== ${scenario} / ${mitigation} / rep ${rep} ==="
            # Bersihkan sisa Mininet run sebelumnya (interface/OVS nyangkut)
            mn -c >/dev/null 2>&1 || true
            python3 topology.py \
                --scenario "$scenario" \
                --mitigation "$mitigation" \
                --outdir "$outdir" \
                --baseline "$BASELINE" \
                --duration "$DURATION" \
                --cooldown "$COOLDOWN" \
                --pps "$PPS" \
                --detector-mode "$DETECTOR_MODE" \
                "${extra_args[@]}" \
                2>&1 | tee "${outdir}_console.log" || \
                echo "!! run gagal: ${outdir} (lanjut ke run berikutnya)"
        done
    done
done
mn -c >/dev/null 2>&1 || true

# --- ringkasan -----------------------------------------------------------
python3 analyze_logs.py "$ROOT" || echo "analyze_logs gagal; log mentah tetap di ${ROOT}/"
echo
echo "Selesai. File yang dihasilkan per run di ${ROOT}/<skenario>_<ablasi>_rep<N>/:"
echo "  scenario.json          metadata + timestamp mulai/berhenti serangan"
echo "  detector.csv           entropi/rate/alarm per jendela 1 detik"
echo "  detector_alarms.log    baris alarm detektor"
echo "  mitigation.csv         timestamp mitigasi diterapkan/dilepas"
echo "  iperf_c1/c2/c3.json    throughput trafik sah (TCP)"
echo "  iperf_bg_c2/c3.json    loss trafik sah latar (UDP)"
echo "  ping_c1.log            latency probe c1 -> srv"
echo "  hping3_a1/a2.log       keluaran penyerang (skenario serangan)"
echo "  topology_state.json    IP/port/link topologi"
echo "  *_console.log          log konsol per run (di ${ROOT}/)"
echo "Ringkasan semua run: ${ROOT}/summary.csv"
echo "Kirim folder ${ROOT}/ (atau minimal summary.csv + detector.csv tiap run)"
echo "kembali ke Muse untuk dianalisis. File milik root; bila perlu:"
echo "  sudo chown -R \"\$USER\" ${ROOT}"
