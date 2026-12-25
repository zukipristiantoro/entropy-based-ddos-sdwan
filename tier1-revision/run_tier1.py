#!/usr/bin/env python3
"""Jalankan eksperimen Tingkat 1 nomor 1-3 (simulator). Lihat tier1_sim.py.

Keluaran: exp1_nonoracle.csv, exp1_stats.csv, exp2_single_port_flash.csv,
exp3_legit_icmp.csv, run_log.txt. Seed 1-12 sama seperti eksperimen lama.
"""
import os
import sys
import time

import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(__file__))
from tier1_sim import run_tier1  # noqa: E402

HERE = os.path.dirname(__file__)
SEEDS = list(range(1, 13))


def ci95(x):
    x = np.asarray(x, dtype=float)
    if len(x) < 2:
        return 0.0
    return float(stats.t.ppf(0.975, len(x) - 1)
                 * x.std(ddof=1) / np.sqrt(len(x)))


def collect(jobs):
    """jobs: list dict kwargs run_tier1 + label skenario tampilan."""
    rows = []
    for job in jobs:
        label = job.pop("label", job["scenario"])
        for seed in SEEDS:
            for r in run_tier1(seed=seed, **job):
                r["label"] = label
                rows.append(r)
    return pd.DataFrame(rows)


def summarize(df, group_cols):
    """Rata-rata fase event per seed (normal: jendela >=20), lalu mean+-CI95."""
    out, per_seed = [], {}
    for keys, g in df.groupby(group_cols):
        if not isinstance(keys, tuple):
            keys = (keys,)
        sub = g[g.window >= 20] if keys[0] == "normal" else g[g.phase == "event"]
        ps = sub.groupby("seed").agg(
            loss=("legit_packet_loss_pct", "mean"),
            thr=("legit_throughput_mbps", "mean"),
            lat=("legit_latency_ms", "mean"),
            alert=("alarm_ip", "mean"), confirm=("confirm", "mean"),
            icmp_alarm=("alarm_icmp_share", "mean"),
            rl=("ratelimit_active", "mean"), rr=("reroute_active", "mean"),
            h_ip=("entropy_dst_ip", "mean"),
            h_port=("entropy_dst_port_l4", "mean"),
            icmp_share=("icmp_share", "mean"))
        per_seed[keys] = ps
        row = dict(zip(group_cols, keys))
        for m in ("loss", "thr", "lat"):
            row[f"{m}_mean"] = ps[m].mean()
            row[f"{m}_ci95"] = ci95(ps[m])
        for m in ("alert", "confirm", "icmp_alarm", "rl", "rr"):
            row[f"{m}_pct"] = ps[m].mean() * 100
        row["h_ip_mean"] = ps.h_ip.mean()
        row["h_port_mean"] = ps.h_port.mean()
        row["icmp_share_mean"] = ps.icmp_share.mean()
        row["n_seeds"] = len(SEEDS)
        out.append(row)
    return pd.DataFrame(out), per_seed


def wilcoxon_rows(per_seed, scenarios):
    rows = []
    for sc in scenarios:
        for pol in ("two_stage", "reroute_only"):
            for metric in ("loss", "thr", "lat"):
                a = per_seed[(sc, pol, "nonoracle")][metric]
                b = per_seed[(sc, pol, "oracle")][metric]
                p = np.nan if np.allclose(a, b) else stats.wilcoxon(a, b).pvalue
                rows.append({"scenario": sc, "policy": pol, "metric": metric,
                             "nonoracle_mean": a.mean(), "oracle_mean": b.mean(),
                             "wilcoxon_p": p})
        for metric in ("loss", "thr", "lat"):
            a = per_seed[(sc, "two_stage", "nonoracle")][metric]
            b = per_seed[(sc, "none", "oracle")][metric]
            p = np.nan if np.allclose(a, b) else stats.wilcoxon(a, b).pvalue
            rows.append({"scenario": sc, "policy": "two_stage_nonoracle_vs_none",
                         "metric": metric, "nonoracle_mean": a.mean(),
                         "oracle_mean": b.mean(), "wilcoxon_p": p})
    return pd.DataFrame(rows)


def main():
    t0 = time.time()
    pd.set_option("display.width", 220)

    # ---- sanity: oracle mereplikasi mitigation_policies.csv lama
    old = pd.read_csv(os.path.join(HERE, "..", "port-entropy",
                                   "mitigation_policies.csv"))
    chk = collect([{"scenario": s, "policy": "two_stage", "mode": "oracle"}
                   for s in ("flash_crowd", "udp_flood_high",
                             "syn_flood_high", "icmp_flood_high")])
    summ, _ = summarize(chk, ["label", "policy", "mode"])
    diffs = []
    for _, r in summ.iterrows():
        o = old[(old.scenario == r.label) & (old.policy == "two_stage")]
        diffs.append(abs(r.loss_mean - o.loss_mean_pct.iloc[0]))
    print(f"sanity replikasi oracle vs lama: max|diff loss|={max(diffs):.2e}")
    assert max(diffs) < 1e-9

    # ---- Eksperimen 1: oracle vs non-oracle
    sc1 = ["flash_crowd"] + [f"{a}_{i}" for a in
                             ("udp_flood", "syn_flood", "icmp_flood")
                             for i in ("medium", "high")]
    jobs = []
    for sc in sc1:
        jobs.append({"scenario": sc, "policy": "none", "mode": "oracle"})
        for pol in ("reroute_only", "two_stage"):
            for mode in ("oracle", "nonoracle"):
                jobs.append({"scenario": sc, "policy": pol, "mode": mode})
    df1 = collect(jobs)
    exp1, ps1 = summarize(df1, ["label", "policy", "mode"])
    exp1.to_csv(os.path.join(HERE, "exp1_nonoracle.csv"), index=False)
    st1 = wilcoxon_rows(ps1, sc1)
    st1.to_csv(os.path.join(HERE, "exp1_stats.csv"), index=False)
    print("\n== EXP1 loss sah % (event, mean) ==")
    print(exp1.pivot_table(index="label", columns=["policy", "mode"],
                           values="loss_mean").round(2).to_string())
    print("\n== EXP1 throughput Mbps / latency ms, two_stage ==")
    t = exp1[exp1.policy == "two_stage"]
    print(t.pivot_table(index="label", columns="mode",
                        values=["thr_mean", "lat_mean"]).round(2).to_string())
    print("\n== EXP1 Wilcoxon loss nonoracle vs oracle (two_stage) ==")
    print(st1[(st1.policy == "two_stage") & (st1.metric == "loss")]
          .round(4).to_string(index=False))

    # ---- Eksperimen 2: flash crowd satu port
    jobs = []
    for single, label in ((False, "flash_crowd_multiport"),
                          (True, "flash_crowd_single_port")):
        jobs.append({"scenario": "flash_crowd", "label": label,
                     "policy": "none", "mode": "oracle",
                     "flash_single_port": single})
        for pol in ("reroute_only", "two_stage"):
            for mode in ("oracle", "nonoracle"):
                jobs.append({"scenario": "flash_crowd", "label": label,
                             "policy": pol, "mode": mode,
                             "flash_single_port": single})
    df2 = collect(jobs)
    exp2, _ = summarize(df2, ["label", "policy", "mode"])
    exp2.to_csv(os.path.join(HERE, "exp2_single_port_flash.csv"), index=False)
    print("\n== EXP2 flash crowd: alert/confirm/rl% dan loss% ==")
    print(exp2[["label", "policy", "mode", "alert_pct", "confirm_pct",
                "rl_pct", "loss_mean", "thr_mean", "h_port_mean"]]
          .round(2).to_string(index=False))

    # ---- Eksperimen 3: ICMP sah
    jobs = []
    for share in (0.0, 0.01, 0.05, 0.15):
        for sc in ("normal", "flash_crowd", "icmp_flood_medium",
                   "icmp_flood_high"):
            for pol in ("none", "two_stage"):
                jobs.append({"scenario": sc, "policy": pol,
                             "mode": "nonoracle",
                             "legit_icmp_share": share})
    df3 = collect(jobs)
    exp3, _ = summarize(df3, ["label", "policy", "legit_icmp_share"])
    exp3.to_csv(os.path.join(HERE, "exp3_legit_icmp.csv"), index=False)
    print("\n== EXP3 ICMP sah (nonoracle): confirm/rl% dan loss% ==")
    print(exp3[["label", "policy", "legit_icmp_share", "alert_pct",
                "icmp_alarm_pct", "confirm_pct", "rl_pct", "loss_mean",
                "icmp_share_mean"]].round(3).to_string(index=False))

    dur = time.time() - t0
    with open(os.path.join(HERE, "run_log.txt"), "w") as f:
        f.write(f"python3 run_tier1.py\nseed 1-12; exp1 skenario {sc1}; "
                f"exp2 flash single/multi port; exp3 legit_icmp_share "
                f"0/0.01/0.05/0.15\nsanity oracle vs lama "
                f"max|diff|={max(diffs):.2e}\ndurasi {dur:.1f} detik, "
                f"python {sys.version.split()[0]}, numpy {np.__version__}, "
                f"pandas {pd.__version__}\n")
    print(f"\nselesai {dur:.1f} detik")


if __name__ == "__main__":
    main()
