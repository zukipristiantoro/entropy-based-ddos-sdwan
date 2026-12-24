#!/usr/bin/env python3
"""
Validasi deteksi entropy pada subset CSV CIC-DDoS2019 (CICFlowMeter-V3).

BELUM PERNAH DIJALANKAN pada data CIC-DDoS2019 asli pada saat ditulis
(2026-12-24): akses resmi dataset butuh formulir user (lihat ACCESS.md).
Logika skrip diuji hanya pada fixture sintetis kecil di /tmp (bukan hasil
dataset). Jalankan setelah subset CSV resmi ada di data/.

Metode (parameter dipilih dari data benign saja, bukan tuning ke serangan):
- Agregasi flow per jendela waktu tetap (default 5 detik) berdasarkan kolom
  Timestamp flow. Per jendela dihitung: jumlah flow, flow rate, packet rate
  (Tot Fwd Pkts + Tot Bwd Pkts bila kolom ada), dan Shannon entropy (bit)
  distribusi Source IP, Destination IP, Source Port, Destination Port.
- Jendela kalibrasi benign = jendela tanpa flow serangan (semua Label BENIGN)
  dengan jumlah flow >= --min-flows. Dari jendela ini saja diturunkan:
  * threshold statis dua sisi per fitur entropy: di luar [p0.5, p99.5] benign
    ATAU |H - median| > k * 1.4826 * MAD (k default 5), mana yang lebih lebar
    dipakai sebagai batas (konservatif terhadap false positive);
  * threshold flow-rate satu sisi: > max(p99.5 benign, median + k*1.4826*MAD).
  Dua sisi untuk entropy karena arah perubahan bergantung serangan: SYN/UDP
  flood dari banyak sumber/port acak menaikkan entropy src/port, sedangkan
  konsentrasi ke satu korban menurunkan entropy dst IP. Fitur yang jenuh
  (mis. dst IP nyaris konstan) akan terlihat dari statistik benign-nya dan
  harus dilaporkan apa adanya, bukan dipaksa informatif.
- Threshold adaptif EWMA (pembanding): mean/var EWMA per fitur entropy +
  flow rate, alpha default 0.05, alarm bila |x - mean| > 3*sigma (flow rate
  satu sisi ke atas). EWMA diinisialisasi dari jendela benign pertama dan
  hanya diperbarui pada jendela yang TIDAK alarm (anti poisoning sederhana).
  Warm-up: --ewma-warmup jendela benign pertama tidak dinilai.
- Penilaian: jendela serangan per jenis = jendela dengan >=50% flow berlabel
  serangan tsb; detection rate = fraksi jendela serangan yang alarm.
  FPR = fraksi jendela benign murni (di luar kalibrasi? dilaporkan untuk
  semua jendela benign murni, dengan catatan kalibrasi memakai jendela yang
  sama -> FPR in-sample, optimistis; lihat README) yang alarm.
  Detection delay per file/serangan = waktu jendela alarm pertama pada/setelah
  timestamp flow serangan pertama file itu, dikurangi timestamp tsb (detik);
  alarm sebelum serangan pertama dilaporkan terpisah, tidak dihitung delay
  negatif.

Input : satu atau lebih CSV CICFlowMeter (boleh .csv.gz). Kolom dicari secara
        toleran terhadap spasi/kapitalisasi: Timestamp, Source IP, Source Port,
        Destination IP, Destination Port, Label, Tot Fwd Pkts, Tot Bwd Pkts.
Output: cic_summary.csv (per file x serangan x detektor), cic_windows.csv
        (per jendela, untuk audit), figur PNG entropy time series per file,
        dan ringkasan tercetak (redirect ke run_log.txt saat menjalankan).

Contoh:
  python3 analyze_cic.py data/03-11/UDP.csv data/03-11/Syn.csv \
      --window 5 --outdir . 2>&1 | tee run_log.txt
"""
import argparse
import math
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd

# matplotlib tanpa display
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ENTROPY_FEATURES = ["H_src_ip", "H_dst_ip", "H_src_port", "H_dst_port"]


def shannon_entropy_bits(values):
    """Entropy Shannon (bit) dari distribusi empiris values (list/array)."""
    n = len(values)
    if n == 0:
        return float("nan")
    counts = np.fromiter(Counter(values).values(), dtype=float)
    p = counts / counts.sum()
    return float(-(p * np.log2(p)).sum())


def find_col(columns, candidates):
    norm = {c.strip().lower().replace(" ", ""): c for c in columns}
    for cand in candidates:
        key = cand.lower().replace(" ", "")
        if key in norm:
            return norm[key]
    return None


def load_flows(path, chunksize=200_000):
    """Baca hanya kolom yang perlu, chunked. Kembalikan DataFrame ringkas."""
    header = pd.read_csv(path, nrows=0)
    cols = list(header.columns)
    mapping = {
        "ts": find_col(cols, ["Timestamp"]),
        "src_ip": find_col(cols, ["Source IP", "Src IP"]),
        "src_port": find_col(cols, ["Source Port", "Src Port"]),
        "dst_ip": find_col(cols, ["Destination IP", "Dst IP"]),
        "dst_port": find_col(cols, ["Destination Port", "Dst Port"]),
        "label": find_col(cols, ["Label"]),
        "fwd_pkts": find_col(cols, ["Tot Fwd Pkts", "Total Fwd Packets"]),
        "bwd_pkts": find_col(cols, ["Tot Bwd Pkts", "Total Backward Packets"]),
    }
    missing = [k for k in ("ts", "src_ip", "src_port", "dst_ip", "dst_port", "label")
               if mapping[k] is None]
    if missing:
        raise SystemExit(f"{path}: kolom wajib tidak ditemukan: {missing}; "
                         f"kolom tersedia: {cols}")
    usecols = [v for v in mapping.values() if v is not None]
    frames = []
    for chunk in pd.read_csv(path, usecols=usecols, chunksize=chunksize,
                             low_memory=False):
        chunk = chunk.rename(columns={v: k for k, v in mapping.items() if v})
        frames.append(chunk)
    df = pd.concat(frames, ignore_index=True)
    # Timestamp CICFlowMeter lazimnya 'DD/MM/YYYY HH:MM:SS' atau ISO; coba
    # dayfirst dulu, fallback inferensi pandas. Baris gagal parse dibuang+dicatat.
    # Mirror Kaggle/HF memakai ISO 'YYYY-MM-DD HH:MM:SS.ffffff'; dayfirst=True
    # akan menukar bulan/tanggal ISO, jadi coba parse ISO dulu.
    ts = pd.to_datetime(df["ts"], errors="coerce", format="ISO8601")
    if ts.isna().mean() > 0.5:
        ts = pd.to_datetime(df["ts"], dayfirst=True, errors="coerce")
    n_bad = int(ts.isna().sum())
    df = df.assign(ts=ts).dropna(subset=["ts"]).sort_values("ts")
    df["label"] = df["label"].astype(str).str.strip()
    for c in ("fwd_pkts", "bwd_pkts"):
        if c not in df:
            df[c] = 0
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)
    print(f"[{os.path.basename(path)}] flow terbaca={len(df)} "
          f"timestamp_gagal_parse={n_bad} rentang={df['ts'].min()} .. {df['ts'].max()}")
    print(f"  label: {df['label'].value_counts().to_dict()}")
    print(f"  unik src_ip={df['src_ip'].nunique()} dst_ip={df['dst_ip'].nunique()} "
          f"src_port={df['src_port'].nunique()} dst_port={df['dst_port'].nunique()}")
    top_dst = df["dst_ip"].value_counts(normalize=True).head(3)
    print(f"  dst_ip teratas (fraksi flow): {top_dst.round(4).to_dict()}")
    return df


def windowize(df, window_s, source_name):
    """Agregasi per jendela waktu tetap sejak flow pertama file ini."""
    t0 = df["ts"].iloc[0].floor("s")
    idx = ((df["ts"] - t0).dt.total_seconds() // window_s).astype(int)
    rows = []
    for w, g in df.groupby(idx):
        labels = g["label"]
        attack = labels[labels.str.upper() != "BENIGN"]
        rows.append({
            "source_file": source_name,
            "window_start": t0 + pd.Timedelta(seconds=int(w) * window_s),
            "n_flows": len(g),
            "flow_rate": len(g) / window_s,
            "packet_rate": float(g["fwd_pkts"].sum() + g["bwd_pkts"].sum()) / window_s,
            "H_src_ip": shannon_entropy_bits(g["src_ip"].astype(str)),
            "H_dst_ip": shannon_entropy_bits(g["dst_ip"].astype(str)),
            "H_src_port": shannon_entropy_bits(g["src_port"].astype(str)),
            "H_dst_port": shannon_entropy_bits(g["dst_port"].astype(str)),
            "frac_attack": float((labels.str.upper() != "BENIGN").mean()),
            "dominant_attack": (attack.value_counts().idxmax()
                                if len(attack) else "BENIGN"),
            "frac_dominant_attack": (float((labels == attack.value_counts().idxmax()).mean())
                                     if len(attack) else 0.0),
        })
    return pd.DataFrame(rows).sort_values("window_start").reset_index(drop=True)


def benign_bounds(series, k):
    """Batas dua sisi dari benign saja: gabungan persentil & median+-k*sigma_MAD,
    diambil yang lebih lebar (konservatif)."""
    med = float(series.median())
    mad = float((series - med).abs().median())
    sigma = 1.4826 * mad
    lo = min(float(series.quantile(0.005)), med - k * sigma)
    hi = max(float(series.quantile(0.995)), med + k * sigma)
    return lo, hi, med, sigma


def static_alarms(win, calib_mask, k):
    bounds = {}
    alarm = pd.Series(False, index=win.index)
    for feat in ENTROPY_FEATURES:
        lo, hi, med, sigma = benign_bounds(win.loc[calib_mask, feat], k)
        bounds[feat] = (lo, hi, med, sigma)
        alarm |= (win[feat] < lo) | (win[feat] > hi)
    lo_r, hi_r, med_r, sigma_r = benign_bounds(win.loc[calib_mask, "flow_rate"], k)
    bounds["flow_rate"] = (lo_r, hi_r, med_r, sigma_r)
    alarm |= win["flow_rate"] > hi_r
    return alarm, bounds


def ewma_alarms(win, alpha, n_sigma, warmup_benign):
    """EWMA per fitur; update hanya saat tidak alarm. Inisialisasi dari
    jendela benign murni pertama; warm-up benign tidak dinilai (alarm=False)."""
    feats = ENTROPY_FEATURES + ["flow_rate"]
    mean = {f: None for f in feats}
    var = {f: 0.0 for f in feats}
    alarm = pd.Series(False, index=win.index)
    benign_seen = 0
    for i, row in win.iterrows():
        is_benign = row["frac_attack"] == 0.0
        if mean[feats[0]] is None:
            if not is_benign:
                continue
            for f in feats:
                mean[f] = float(row[f])
            benign_seen = 1
            continue
        fired = False
        for f in feats:
            sigma = math.sqrt(var[f]) if var[f] > 0 else 0.0
            # sigma 0 (fitur konstan, mis. dst IP jenuh): penyimpangan apa pun
            # dari mean dianggap alarm hanya bila benar-benar berubah.
            dev = float(row[f]) - mean[f]
            if f == "flow_rate":
                fired |= dev > max(n_sigma * sigma, 0.0) and dev > 0
            else:
                fired |= abs(dev) > n_sigma * sigma and dev != 0
        if is_benign and benign_seen < warmup_benign:
            fired = False  # masa warm-up: bangun baseline dulu
        alarm.loc[i] = bool(fired)
        if is_benign:
            benign_seen += 1
        if not fired:
            for f in feats:
                dev = float(row[f]) - mean[f]
                mean[f] += alpha * dev
                var[f] = (1 - alpha) * (var[f] + alpha * dev * dev)
    return alarm


def summarize(win, df, source_name):
    rows = []
    benign_mask = win["frac_attack"] == 0.0
    for detector in ("static", "ewma"):
        col = f"alarm_{detector}"
        fpr = float(win.loc[benign_mask, col].mean()) if benign_mask.any() else float("nan")
        for atk in sorted(df.loc[df["label"].str.upper() != "BENIGN", "label"].unique()):
            atk_win = win[(win["dominant_attack"] == atk)
                          & (win["frac_dominant_attack"] >= 0.5)]
            first_atk_ts = df.loc[df["label"] == atk, "ts"].min()
            after = win[(win["window_start"] >= first_atk_ts.floor("s")) & win[col]]
            delay = (float((after["window_start"].iloc[0] - first_atk_ts).total_seconds())
                     if len(after) else float("nan"))
            pre_alarms = int(((win["window_start"] < first_atk_ts.floor("s"))
                              & win[col]).sum())
            rows.append({
                "source_file": source_name, "attack_label": atk,
                "detector": detector,
                "n_attack_windows": len(atk_win),
                "detection_rate": (float(atk_win[col].mean())
                                   if len(atk_win) else float("nan")),
                "n_benign_windows": int(benign_mask.sum()),
                "false_positive_rate_benign": fpr,
                "first_attack_flow_ts": first_atk_ts,
                "detection_delay_s": delay,
                "alarms_before_first_attack": pre_alarms,
            })
    return rows


def plot_windows(win, bounds, out_png, source_name):
    fig, axes = plt.subplots(len(ENTROPY_FEATURES) + 1, 1, figsize=(12, 10),
                             sharex=True)
    x = win["window_start"]
    attack_span = win["frac_attack"] >= 0.5
    for ax, feat in zip(axes, ENTROPY_FEATURES):
        ax.plot(x, win[feat], lw=0.8, label=feat)
        lo, hi, _, _ = bounds[feat]
        ax.axhline(lo, color="r", ls="--", lw=0.8)
        ax.axhline(hi, color="r", ls="--", lw=0.8, label="batas benign (statis)")
        ax.fill_between(x, ax.get_ylim()[0], ax.get_ylim()[1],
                        where=attack_span, color="orange", alpha=0.25,
                        label="jendela >=50% serangan")
        ax.set_ylabel("bit")
        ax.legend(loc="best", fontsize=7)
        ax.set_title(feat, fontsize=9, loc="left")
    ax = axes[-1]
    ax.plot(x, win["flow_rate"], lw=0.8, label="flow/s")
    ax.axhline(bounds["flow_rate"][1], color="r", ls="--", lw=0.8,
               label="batas atas benign")
    ax.set_yscale("symlog")
    ax.set_ylabel("flow/s (symlog)")
    ax.legend(loc="best", fontsize=7)
    fig.suptitle(f"Entropy time series — {source_name} "
                 f"(oranye = jendela serangan; garis merah = threshold benign)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)
    print(f"  figur: {out_png}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("csv", nargs="+", help="CSV CICFlowMeter (boleh .gz)")
    ap.add_argument("--window", type=int, default=5, help="lebar jendela detik (default 5)")
    ap.add_argument("--min-flows", type=int, default=10,
                    help="min flow per jendela kalibrasi benign (default 10)")
    ap.add_argument("--k", type=float, default=5.0,
                    help="pengali sigma-MAD threshold statis (default 5)")
    ap.add_argument("--ewma-alpha", type=float, default=0.05)
    ap.add_argument("--ewma-sigma", type=float, default=3.0)
    ap.add_argument("--ewma-warmup", type=int, default=20,
                    help="jendela benign warm-up EWMA (default 20)")
    ap.add_argument("--outdir", default=".")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    print(f"parameter: window={args.window}s min_flows={args.min_flows} k={args.k} "
          f"ewma_alpha={args.ewma_alpha} ewma_sigma={args.ewma_sigma} "
          f"ewma_warmup={args.ewma_warmup}")

    all_windows, summary_rows = [], []
    for path in args.csv:
        name = path.replace(os.sep, "_")
        df = load_flows(path)
        win = windowize(df, args.window, name)
        calib = (win["frac_attack"] == 0.0) & (win["n_flows"] >= args.min_flows)
        print(f"  jendela total={len(win)} kalibrasi_benign={int(calib.sum())} "
              f"benign_murni={int((win['frac_attack'] == 0).sum())} "
              f"serangan>=50%={int((win['frac_dominant_attack'] >= 0.5).sum())}")
        if calib.sum() < 10:
            print("  PERINGATAN: jendela kalibrasi benign <10 — threshold tidak "
                  "andal; pertimbangkan --min-flows lebih kecil / --window lebih "
                  "besar, dan laporkan keterbatasan ini apa adanya.")
        if calib.sum() == 0:
            print("  LEWATI file ini: tidak ada jendela benign murni untuk kalibrasi.")
            continue
        win["alarm_static"], bounds = static_alarms(win, calib, args.k)
        for feat, (lo, hi, med, sigma) in bounds.items():
            print(f"  threshold {feat}: [{lo:.4f}, {hi:.4f}] "
                  f"(median benign={med:.4f}, sigma_MAD={sigma:.4f})")
        win["alarm_ewma"] = ewma_alarms(win, args.ewma_alpha, args.ewma_sigma,
                                        args.ewma_warmup)
        summary_rows += summarize(win, df, name)
        plot_windows(win, bounds,
                     os.path.join(args.outdir,
                                  f"entropy_{os.path.splitext(name)[0]}.png"), name)
        all_windows.append(win)

    if not summary_rows:
        sys.exit("Tidak ada file yang berhasil dianalisis.")
    summary = pd.DataFrame(summary_rows)
    summary_path = os.path.join(args.outdir, "cic_summary.csv")
    summary.to_csv(summary_path, index=False)
    pd.concat(all_windows, ignore_index=True).to_csv(
        os.path.join(args.outdir, "cic_windows.csv"), index=False)
    print(f"\nringkasan: {summary_path}")
    print(summary.to_string(index=False))


if __name__ == "__main__":
    main()
