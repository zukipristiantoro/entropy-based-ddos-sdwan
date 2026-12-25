#!/usr/bin/env python3
"""Eksperimen Tingkat 1 nomor 4: analog konfirmasi flow-level di CIC.

Konfirmasi lama paper (entropy port tujuan RUNTUH) gagal di flow records
CIC-DDoS2019 (two-stage 2,9-32,4%) karena entropy port serangan justru
NAIK (flow menyebar ke port tujuan acak). Di sini diuji sinyal searah
data flow: konfirmasi bila H_dst_port TCP/UDP di ATAS threshold tinggi
yang dikalibrasi HANYA dari jendela benign murni >=10 flow
(median + k*1,4826*MAD, k=3 sama seperti aturan lama), digabung alert
dst-IP entropy runtuh yang sama persis seperti analisis sebelumnya,
atau icmp_share > 10% (jalur lama, ~tidak pernah aktif di subset ini).
Tidak ada tuning pada data serangan; sensitivitas k=2..5 dilaporkan
terpisah dan dilabeli eksploratori.

Sumber jendela: ../cic-ddos2019/results/two_stage_windows.csv hasil
two_stage_cic.py (jendela 5 detik, fitur sama), agar definisi jendela
identik dengan angka lama. Evaluasi: jendela serangan dominan >=50%;
FPR benign semua jendela benign murni dan subset >=10 flow.
Keluaran: exp4_cic_flow_confirm.csv, exp4_cic_sensitivity.csv.
"""
import os

import numpy as np
import pandas as pd

HERE = os.path.dirname(__file__)
WIN = os.path.join(HERE, "..", "cic-ddos2019", "results",
                   "two_stage_windows.csv")


def thr(s, k, side):
    med = s.median()
    mad = 1.4826 * (s - med).abs().median()
    return (med - k * mad if side == "low" else med + k * mad), med, mad


def evaluate(win, k=3.0):
    calib = win[(win.frac_attack == 0) & (win.n_flows >= 10)]
    t_alert, m_ip, _ = thr(calib.H_dst_ip, 3.0, "low")     # sama seperti lama
    t_old, m_port, _ = thr(calib.H_dst_port, 3.0, "low")   # konfirmasi lama
    t_flow, _, _ = thr(calib.H_dst_port, k, "high")        # analog flow
    alert = win.H_dst_ip < t_alert
    confirm_old = (win.H_dst_port < t_old) | (win.icmp_share > 0.10)
    confirm_flow = (win.H_dst_port > t_flow) | (win.icmp_share > 0.10)
    dets = {
        "alert_only": alert,
        "confirm_old_port_collapse": confirm_old,
        "two_stage_old": alert & confirm_old,
        "confirm_flow_port_rise": confirm_flow,
        "two_stage_flow": alert & confirm_flow,
    }
    benign = win[win.frac_attack == 0]
    benign10 = benign[benign.n_flows >= 10]
    rows = []
    attacks = sorted(win.loc[win.frac_dominant >= 0.5,
                             "dominant_attack"].unique())
    for name, det in dets.items():
        det = det.reindex(win.index).fillna(False)
        fpr_all = float(det.loc[benign.index].mean())
        fpr_10 = float(det.loc[benign10.index].mean())
        for atk in attacks:
            sub = win[(win.dominant_attack == atk)
                      & (win.frac_dominant >= 0.5)]
            sub50 = sub[sub.n_flows >= 50]
            rows.append({
                "k_flow": k, "detector": name, "attack": atk,
                "n_windows": len(sub),
                "detection_rate": float(det.loc[sub.index].mean()),
                "n_windows_ge50flows": len(sub50),
                "detection_rate_ge50flows":
                    float(det.loc[sub50.index].mean()) if len(sub50) else np.nan,
                "benign_fpr_all": fpr_all, "n_benign": len(benign),
                "benign_fpr_ge10flows": fpr_10, "n_benign_ge10": len(benign10),
            })
    meta = {"n_calib_benign_ge10": len(calib),
            "median_benign_H_dst_ip": m_ip, "thr_alert_below": t_alert,
            "median_benign_H_dst_port": m_port,
            "thr_confirm_old_below": t_old, "thr_confirm_flow_above": t_flow}
    return pd.DataFrame(rows), meta


def main():
    win = pd.read_csv(WIN)
    print(f"jendela total={len(win)} dari {WIN}")
    out, meta = evaluate(win, k=3.0)
    out.to_csv(os.path.join(HERE, "exp4_cic_flow_confirm.csv"), index=False)
    for key, val in meta.items():
        print(f"{key}={val:.4f}" if isinstance(val, float) else f"{key}={val}")
    piv = out.pivot(index="attack", columns="detector",
                    values="detection_rate")
    print("\ndetection rate per serangan (jendela dominan >=50%):")
    print((piv * 100).round(1).to_string())
    print("\nFPR benign:")
    print(out.groupby("detector")[["benign_fpr_all",
                                   "benign_fpr_ge10flows"]]
          .first().mul(100).round(2).to_string())
    print("\ndetection rate jendela serangan >=50 flow (%):")
    print((out.pivot(index="attack", columns="detector",
                     values="detection_rate_ge50flows") * 100)
          .round(1).to_string())
    print("\nn jendela per serangan / >=50 flow:")
    print(out[out.detector == "alert_only"]
          [["attack", "n_windows", "n_windows_ge50flows"]]
          .to_string(index=False))
    print("\nmedian H_dst_port per kelas:")
    cls = win.dominant_attack.where(win.frac_dominant >= 0.5,
                                    "campuran/benign")
    print(win.groupby(cls)[["H_dst_ip", "H_dst_port", "n_flows"]]
          .median().round(3).to_string())

    sens = pd.concat([evaluate(win, k=k)[0] for k in (2.0, 3.0, 4.0, 5.0)],
                     ignore_index=True)
    sens = sens[sens.detector.isin(["confirm_flow_port_rise",
                                    "two_stage_flow"])]
    sens.to_csv(os.path.join(HERE, "exp4_cic_sensitivity.csv"), index=False)
    print("\n== sensitivitas k (EKSPLORATORI): two_stage_flow detection % ==")
    s = sens[sens.detector == "two_stage_flow"]
    print((s.pivot(index="attack", columns="k_flow",
                   values="detection_rate") * 100).round(1).to_string())
    print("FPR benign >=10 flow per k (%):",
          (s.groupby("k_flow").benign_fpr_ge10flows.first() * 100)
          .round(2).to_dict())


if __name__ == "__main__":
    main()
