"""
Jalankan uji detektor entropy port: evaluasi detektor offline (policy none),
sensitivitas k dan ambang icmp_share, dan konsekuensi mitigasi per kebijakan.
Keluaran: detector_variants.csv, sensitivity.csv, mitigation_policies.csv,
stats_tests.csv, figures/*.png, run_log.txt. Lihat README.md.
"""
import os
import sys
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

sys.path.insert(0, os.path.dirname(__file__))
from port_entropy_sim import DETECTOR_VARIANTS, POLICIES, run_policy  # noqa: E402

HERE = os.path.dirname(__file__)
SEEDS = list(range(1, 13))
ALL_SCENARIOS = (["normal", "flash_crowd"] +
                 [f"{a}_{i}" for a in ("udp_flood", "syn_flood", "icmp_flood")
                  for i in ("low", "medium", "high")])
ATTACK_SCENARIOS = [s for s in ALL_SCENARIOS if "flood" in s]
MIT_SCENARIOS = ["normal", "flash_crowd",
                 "udp_flood_low", "udp_flood_high",
                 "syn_flood_low", "syn_flood_high",
                 "icmp_flood_low", "icmp_flood_high"]


def ci95(x):
    x = np.asarray(x, dtype=float)
    if len(x) < 2:
        return 0.0
    return float(stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x)))


def collect(scenarios, policies, **kw):
    rows = []
    for sc in scenarios:
        for pol in policies:
            for seed in SEEDS:
                rows.extend(run_policy(sc, pol, seed, **kw))
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- validasi
def validate_replication(df_none, df_mit):
    """policy none/old_combined/old_reroute harus sama dengan hasil lama."""
    old = pd.read_csv(os.path.join(HERE, "..", "simulator", "summary_tables.csv"))
    checks = []
    mapping = {"none": "none", "old_combined": "combined",
               "old_reroute": "reroute"}
    for pol, cond in mapping.items():
        ev = df_mit[(df_mit.policy == pol) & (df_mit.phase == "event")]
        for sc, g in ev.groupby("scenario"):
            per_seed = g.groupby("seed").legit_packet_loss_pct.mean()
            o = old[(old.scenario == sc) & (old.condition == cond)]
            if len(o) == 0:
                continue
            checks.append(abs(per_seed.mean()
                              - o.legit_packet_loss_pct_mean.iloc[0]))
    # entropy policy none vs dataset lama
    ds = pd.read_csv(os.path.join(HERE, "..", "simulator",
                                  "dataset_synthetic.csv"))
    ds = ds[ds.condition == "none"]
    m = df_none.merge(ds, on=["seed", "scenario", "window"],
                      suffixes=("", "_old"))
    d_ip = (m.entropy_dst_ip - m.entropy_dst_ip_old).abs().max()
    d_port = (m.entropy_dst_port_all - m.entropy_dst_port).abs().max()
    return max(checks), d_ip, d_port


# ---------------------------------------------------------------- detektor
def detector_eval(df_none):
    rows = []
    for variant, fn in DETECTOR_VARIANTS.items():
        df = df_none.copy()
        df["alarm"] = df.apply(fn, axis=1)
        for sc in ALL_SCENARIOS:
            sub = df[df.scenario == sc]
            if sc == "normal":
                sub = sub[sub.window >= 20]          # pasca-warmup
                kind = "false_positive_rate"
            elif sc == "flash_crowd":
                sub = sub[sub.phase == "event"]
                kind = "flash_crowd_alarm_rate"
            else:
                sub = sub[sub.phase == "event"]
                kind = "detection_rate"
            per_seed_rate, det_times, detected = [], [], 0
            for seed, g in sub.groupby("seed"):
                per_seed_rate.append(g.alarm.mean() * 100)
                if kind == "detection_rate":
                    hit = g[g.alarm]
                    if len(hit):
                        detected += 1
                        det_times.append(hit.window.min() - 30)
            rows.append({
                "variant": variant, "scenario": sc, "metric": kind,
                "rate_mean_pct": np.mean(per_seed_rate),
                "rate_ci95_pct": ci95(per_seed_rate),
                "detection_time_mean_s": (np.mean(det_times)
                                          if det_times else np.nan),
                "seeds_detected": detected if kind == "detection_rate" else np.nan,
                "n_seeds": len(SEEDS),
            })
    return pd.DataFrame(rows)


def sensitivity():
    """k EWMA dan ambang icmp_share: ringkasan varian kunci saja."""
    rows = []
    for k in (2.0, 3.0, 4.0, 5.0):
        df = collect(ALL_SCENARIOS, ["none"], k=k)
        ev = detector_eval(df)
        for variant in ("ip_only", "and_honest", "two_stage_confirm"):
            v = ev[ev.variant == variant]
            rows.append({
                "parameter": "ewma_k", "value": k, "variant": variant,
                "detection_mean_pct": v[v.metric == "detection_rate"]
                                      .rate_mean_pct.mean(),
                "detection_min_pct": v[v.metric == "detection_rate"]
                                     .rate_mean_pct.min(),
                "flash_alarm_pct": v[v.metric == "flash_crowd_alarm_rate"]
                                   .rate_mean_pct.iloc[0],
                "fpr_pct": v[v.metric == "false_positive_rate"]
                           .rate_mean_pct.iloc[0],
            })
    for thr in (0.01, 0.05, 0.10, 0.20):
        df = collect(ALL_SCENARIOS, ["none"], icmp_share_thr=thr)
        ev = detector_eval(df)
        v = ev[ev.variant == "two_stage_confirm"]
        rows.append({
            "parameter": "icmp_share_thr", "value": thr,
            "variant": "two_stage_confirm",
            "detection_mean_pct": v[v.metric == "detection_rate"]
                                  .rate_mean_pct.mean(),
            "detection_min_pct": v[v.metric == "detection_rate"]
                                 .rate_mean_pct.min(),
            "flash_alarm_pct": v[v.metric == "flash_crowd_alarm_rate"]
                               .rate_mean_pct.iloc[0],
            "fpr_pct": v[v.metric == "false_positive_rate"]
                       .rate_mean_pct.iloc[0],
        })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- mitigasi
def mitigation_eval(df_mit):
    rows, per_seed_store = [], {}
    ev = df_mit[df_mit.phase == "event"]
    for (sc, pol), g in ev.groupby(["scenario", "policy"]):
        ps = g.groupby("seed").agg(
            loss=("legit_packet_loss_pct", "mean"),
            thr=("legit_throughput_mbps", "mean"),
            lat=("legit_latency_ms", "mean"),
            rl=("ratelimit_active", "mean"),
            rr=("reroute_active", "mean"))
        per_seed_store[(sc, pol)] = ps
        rows.append({
            "scenario": sc, "policy": pol,
            "loss_mean_pct": ps.loss.mean(), "loss_ci95": ci95(ps.loss),
            "throughput_mean_mbps": ps.thr.mean(),
            "throughput_ci95": ci95(ps.thr),
            "latency_mean_ms": ps.lat.mean(), "latency_ci95": ci95(ps.lat),
            "ratelimit_active_pct": ps.rl.mean() * 100,
            "reroute_active_pct": ps.rr.mean() * 100,
            "n_seeds": len(SEEDS),
        })
    # uji Wilcoxon berpasangan per seed: two_stage vs old_combined & none
    stat_rows = []
    for sc in MIT_SCENARIOS:
        for base in ("old_combined", "none"):
            for metric in ("loss", "thr", "lat"):
                a = per_seed_store[(sc, "two_stage")][metric]
                b = per_seed_store[(sc, base)][metric]
                if np.allclose(a, b):
                    p = np.nan
                else:
                    p = stats.wilcoxon(a, b).pvalue
                stat_rows.append({
                    "scenario": sc, "comparison": f"two_stage vs {base}",
                    "metric": metric,
                    "two_stage_mean": a.mean(), "base_mean": b.mean(),
                    "wilcoxon_p": p})
    return pd.DataFrame(rows), pd.DataFrame(stat_rows)


# ---------------------------------------------------------------- figur
def figures(det, mit):
    plt.rcParams.update({"font.size": 9})
    order = ["ip_only", "port_only_naive", "port_only_honest", "and_naive",
             "and_honest", "or_honest", "two_stage_confirm"]
    labels = ["IP only\n(old)", "Port only\n(naive)", "Port only\n(honest)",
              "AND\n(naive)", "AND\n(honest)", "OR\n(honest)",
              "Two-stage\nconfirm"]
    det_mean, det_min, flash, fpr = [], [], [], []
    for v in order:
        d = det[det.variant == v]
        det_mean.append(d[d.metric == "detection_rate"].rate_mean_pct.mean())
        det_min.append(d[d.metric == "detection_rate"].rate_mean_pct.min())
        flash.append(d[d.metric == "flash_crowd_alarm_rate"]
                     .rate_mean_pct.iloc[0])
        fpr.append(d[d.metric == "false_positive_rate"].rate_mean_pct.iloc[0])
    x = np.arange(len(order))
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    w = 0.27
    ax.bar(x - w, det_mean, w, label="Detection rate, mean of 9 attacks")
    ax.bar(x, det_min, w, label="Detection rate, worst attack scenario")
    ax.bar(x + w, flash, w, label="Flash-crowd alarm rate")
    for xi, f in zip(x, fpr):
        ax.plot([xi - 1.5 * w, xi + 1.5 * w], [f, f], color="black", lw=1.2)
    ax.plot([], [], color="black", lw=1.2, label="False positive rate (normal)")
    ax.set_xticks(x, labels)
    ax.set_ylabel("Rate (%)")
    ax.set_ylim(0, 112)
    ax.set_title("Detector variants: detection vs flash-crowd alarm "
                 "(EWMA k=3, 12 seeds)")
    ax.legend(fontsize=7.5, loc="center", bbox_to_anchor=(0.5, -0.32), ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "figures",
                             "fig1_detector_variants.png"), dpi=300)
    plt.close(fig)

    # loss flash crowd + serangan high per kebijakan
    scs = ["flash_crowd", "udp_flood_high", "syn_flood_high", "icmp_flood_high"]
    pols = ["none", "old_combined", "old_reroute", "and_combined",
            "two_stage_portonly", "two_stage"]
    plabels = ["None", "Old combined\n(IP alarm)", "Reroute only\n(old)",
               "AND combined\n(honest)", "Two-stage\n(port only)",
               "Two-stage\n(port+ICMP share)"]
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    x = np.arange(len(scs))
    w = 0.13
    for i, pol in enumerate(pols):
        vals, errs = [], []
        for sc in scs:
            r = mit[(mit.scenario == sc) & (mit.policy == pol)].iloc[0]
            vals.append(r.loss_mean_pct)
            errs.append(r.loss_ci95)
        ax.bar(x + (i - 2.5) * w, vals, w, yerr=errs, capsize=2,
               label=plabels[i])
    ax.set_xticks(x, ["Flash crowd\n(legitimate)", "UDP flood\nhigh",
                      "SYN flood\nhigh", "ICMP flood\nhigh"])
    ax.set_ylabel("Legitimate packet loss (%)")
    ax.set_title("Mitigation consequence by policy (event phase, mean ± CI95, "
                 "12 seeds)")
    ax.legend(fontsize=7.5, ncol=3, loc="center", bbox_to_anchor=(0.5, -0.42))
    fig.tight_layout()
    fig.savefig(os.path.join(HERE, "figures",
                             "fig2_mitigation_loss.png"), dpi=300)
    plt.close(fig)


def main():
    t0 = time.time()
    df_none = collect(ALL_SCENARIOS, ["none"])
    df_mit = collect(MIT_SCENARIOS, POLICIES)
    d_loss, d_ip, d_port = validate_replication(df_none, df_mit)
    print(f"validasi replikasi: max |loss - lama| = {d_loss:.2e}, "
          f"max |h_ip - lama| = {d_ip:.2e}, max |h_port_all - lama| = {d_port:.2e}")
    assert d_loss < 1e-9 and d_ip < 1e-9 and d_port < 1e-9, "replikasi gagal"

    det = detector_eval(df_none)
    det.to_csv(os.path.join(HERE, "detector_variants.csv"), index=False)
    sens = sensitivity()
    sens.to_csv(os.path.join(HERE, "sensitivity.csv"), index=False)
    mit, stat = mitigation_eval(df_mit)
    mit.to_csv(os.path.join(HERE, "mitigation_policies.csv"), index=False)
    stat.to_csv(os.path.join(HERE, "stats_tests.csv"), index=False)
    figures(det, mit)

    pd.set_option("display.width", 200)
    print("\n== detektor (rate %): detection mean/min, flash alarm, FPR ==")
    for v in DETECTOR_VARIANTS:
        d = det[det.variant == v]
        print(f"{v:18s} det_mean={d[d.metric=='detection_rate'].rate_mean_pct.mean():6.2f} "
              f"det_min={d[d.metric=='detection_rate'].rate_mean_pct.min():6.2f} "
              f"flash={d[d.metric=='flash_crowd_alarm_rate'].rate_mean_pct.iloc[0]:6.2f} "
              f"fpr={d[d.metric=='false_positive_rate'].rate_mean_pct.iloc[0]:5.2f}")
    print("\n== detection rate per skenario serangan (%) ==")
    piv = det[det.metric == "detection_rate"].pivot(
        index="scenario", columns="variant", values="rate_mean_pct")
    print(piv.round(1).to_string())
    print("\n== mitigasi: loss sah % (event) ==")
    piv2 = mit.pivot(index="scenario", columns="policy",
                     values="loss_mean_pct")
    print(piv2[POLICIES].round(2).to_string())
    print("\n== sensitivitas ==")
    print(sens.round(2).to_string(index=False))
    dur = time.time() - t0
    with open(os.path.join(HERE, "run_log.txt"), "w") as f:
        f.write(f"python3 run_port_entropy.py\nseed 1-12, skenario detektor "
                f"{len(ALL_SCENARIOS)}, skenario mitigasi {len(MIT_SCENARIOS)}, "
                f"kebijakan {POLICIES}\nvalidasi replikasi vs hasil lama: "
                f"max|loss|={d_loss:.2e} max|h_ip|={d_ip:.2e} "
                f"max|h_port_all|={d_port:.2e}\ndurasi {dur:.1f} detik, "
                f"python {sys.version.split()[0]}, numpy {np.__version__}, "
                f"pandas {pd.__version__}\n")
    print(f"\nselesai {dur:.1f} detik")


if __name__ == "__main__":
    main()
