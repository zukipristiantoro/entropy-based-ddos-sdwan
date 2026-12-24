#!/usr/bin/env python3
"""Uji detektor dua tahap paper SDWAN pada subset CIC-DDoS2019 (mirror).

Detektor paper (simulator): waspada bila entropy IP tujuan runtuh
(H_dst_ip < median_benign - 3*1.4826*MAD_benign) -> rerouting; konfirmasi
bila entropy port tujuan TCP/UDP runtuh dengan aturan sama ATAU fraksi
flow ICMP > 10% -> rate limiting. Threshold dikalibrasi HANYA dari
jendela benign murni (semua flow BENIGN, >=10 flow) yang digabung dari
seluruh file subset, lalu diterapkan ke semua jendela 5 detik.
Varian eksploratori (dilabeli apa adanya, BUKAN detektor paper):
entropy IP sumber naik di atas median+3 sigma-MAD benign.
"""
import os
from collections import Counter

import numpy as np
import pandas as pd

FILES = ["data/03-11/Portmap.csv", "data/03-11/UDPLag.csv",
         "data/01-12/Syn.csv", "data/01-12/UDPLag.csv"]
WINDOW = 5


def entropy(values):
    n = len(values)
    if n == 0:
        return float("nan")
    c = np.fromiter(Counter(values).values(), dtype=float)
    p = c / c.sum()
    return float(-(p * np.log2(p)).sum())


def windows(path):
    cols = [" Source IP", " Source Port", " Destination IP",
            " Destination Port", " Protocol", " Timestamp", " Label"]
    df = pd.read_csv(path, usecols=cols, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], format="ISO8601")
    df = df.sort_values("Timestamp")
    t0 = df["Timestamp"].iloc[0].floor("s")
    idx = ((df["Timestamp"] - t0).dt.total_seconds() // WINDOW).astype(int)
    rows = []
    for w, g in df.groupby(idx):
        atk = g.loc[g["Label"].str.upper() != "BENIGN", "Label"]
        tcpudp = g[g["Protocol"].isin([6, 17])]
        rows.append({
            "file": path, "window_start": t0 + pd.Timedelta(seconds=int(w) * WINDOW),
            "n_flows": len(g),
            "H_dst_ip": entropy(g["Destination IP"].astype(str)),
            "H_src_ip": entropy(g["Source IP"].astype(str)),
            "H_dst_port": entropy(tcpudp["Destination Port"].astype(str)),
            "icmp_share": float((g["Protocol"] == 1).mean()),
            "frac_attack": float((g["Label"].str.upper() != "BENIGN").mean()),
            "dominant_attack": atk.value_counts().idxmax() if len(atk) else "BENIGN",
            "frac_dominant": float((g["Label"] == atk.value_counts().idxmax()).mean()) if len(atk) else 0.0,
        })
    return pd.DataFrame(rows)


def thr_low(s, k=3.0):
    med = s.median()
    return med - k * 1.4826 * (s - med).abs().median(), med


def thr_high(s, k=3.0):
    med = s.median()
    return med + k * 1.4826 * (s - med).abs().median(), med


def main():
    win = pd.concat([windows(f) for f in FILES], ignore_index=True)
    calib = win[(win.frac_attack == 0) & (win.n_flows >= 10)]
    print(f"jendela total={len(win)} kalibrasi benign murni={len(calib)}")
    t_dst, m_dst = thr_low(calib.H_dst_ip)
    t_port, m_port = thr_low(calib.H_dst_port)
    t_src, m_src = thr_high(calib.H_src_ip)
    print(f"H_dst_ip benign median={m_dst:.3f} thr_alert<{t_dst:.3f}")
    print(f"H_dst_port benign median={m_port:.3f} thr_confirm<{t_port:.3f}")
    print(f"H_src_ip benign median={m_src:.3f} thr_exploratori>{t_src:.3f}")
    print("median fitur per kelas jendela:")
    print(win.groupby(win.dominant_attack.where(win.frac_dominant >= 0.5, "campuran/benign"))
          [["H_dst_ip", "H_dst_port", "H_src_ip", "icmp_share", "n_flows"]]
          .median().round(3).to_string())

    win["alert"] = win.H_dst_ip < t_dst
    win["confirm"] = (win.H_dst_port < t_port) | (win.icmp_share > 0.10)
    win["two_stage"] = win.alert & win.confirm
    win["src_rise"] = win.H_src_ip > t_src
    benign = win[win.frac_attack == 0]
    rows = []
    for det in ["alert", "confirm", "two_stage", "src_rise"]:
        fpr = float(benign[det].mean())
        for atk in sorted(win.loc[win.frac_dominant >= 0.5, "dominant_attack"].unique()):
            sub = win[(win.dominant_attack == atk) & (win.frac_dominant >= 0.5)]
            rows.append({"detector": det, "attack": atk, "n_windows": len(sub),
                         "detection_rate": round(float(sub[det].mean()), 4),
                         "benign_fpr": round(fpr, 4),
                         "n_benign_windows": len(benign)})
    out = pd.DataFrame(rows)
    os.makedirs("results", exist_ok=True)
    out.to_csv("results/two_stage_summary.csv", index=False)
    win.to_csv("results/two_stage_windows.csv", index=False)
    print(out.to_string(index=False))


if __name__ == "__main__":
    main()
