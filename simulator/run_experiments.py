"""
Menjalankan seluruh eksperimen: 11 skenario x 4 kondisi ablasi x 12 seed.
Menghasilkan dataset_synthetic.csv, summary_tables.csv, stats_tests.csv,
dan 3 figur PNG (300 dpi) di figures/.

Jalankan:  python3 run_experiments.py
"""
import time
import platform
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy import stats

from sdwan_sim import run_simulation, SCENARIOS, CONDITIONS, EVENT_START, EVENT_END

SEEDS = list(range(1, 13))          # 12 seed per skenario x kondisi
plt.rcParams.update({"font.size": 9, "axes.grid": True, "grid.alpha": 0.3,
                     "figure.dpi": 300, "savefig.dpi": 300})


def ci95(values):
    v = np.asarray(values, dtype=float)
    v = v[~np.isnan(v)]
    if len(v) < 2:
        return np.nan
    return 1.96 * v.std(ddof=1) / np.sqrt(len(v))


def main():
    t0 = time.time()
    print(f"Python {platform.python_version()} | numpy {np.__version__} | "
          f"pandas {pd.__version__} | matplotlib {matplotlib.__version__}")
    print(f"Skenario={len(SCENARIOS)} kondisi={len(CONDITIONS)} seed={len(SEEDS)}")

    all_rows = []
    for scenario in SCENARIOS:
        for condition in CONDITIONS:
            for seed in SEEDS:
                all_rows.extend(run_simulation(scenario, condition, seed))
        print(f"  selesai: {scenario}")
    df = pd.DataFrame(all_rows)
    df.to_csv("dataset_synthetic.csv", index=False)
    print(f"dataset_synthetic.csv: {len(df)} baris x {len(df.columns)} kolom")

    # ------------------------------------------------ ringkasan per run
    # Metrik QoS dihitung pada fase event; deteksi pada fase event (attack/
    # flash) dan seluruh jendela berlabel normal untuk false positive.
    run_rows = []
    for (scenario, condition, seed), g in df.groupby(
            ["scenario", "condition", "seed"]):
        ev = g[g.phase == "event"]
        normal_w = g[g.label == "normal"]
        is_attack = ev.label.iloc[0] not in ("normal", "flash_crowd")
        det_time = np.nan
        if is_attack:
            alarms = ev[ev.alarm_ewma]
            if len(alarms):
                det_time = float(alarms.window.iloc[0] - EVENT_START)
        run_rows.append({
            "scenario": scenario, "condition": condition, "seed": seed,
            "legit_packet_loss_pct": ev.legit_packet_loss_pct.mean(),
            "legit_throughput_mbps": ev.legit_throughput_mbps.mean(),
            "legit_latency_ms": ev.legit_latency_ms.mean(),
            "detection_time_s": det_time,
            "detection_rate_ewma": ev.alarm_ewma.mean() if is_attack else np.nan,
            "detection_rate_static": ev.alarm_static.mean() if is_attack else np.nan,
            "fp_rate_ewma_normal": normal_w.alarm_ewma.mean(),
            "fp_rate_static_normal": normal_w.alarm_static.mean(),
            "alarm_rate_ewma_event": ev.alarm_ewma.mean(),
            "alarm_rate_static_event": ev.alarm_static.mean(),
        })
    runs = pd.DataFrame(run_rows)

    # ------------------------------------------------ summary_tables.csv
    metrics = ["legit_packet_loss_pct", "legit_throughput_mbps",
               "legit_latency_ms", "detection_time_s",
               "detection_rate_ewma", "detection_rate_static",
               "fp_rate_ewma_normal", "fp_rate_static_normal",
               "alarm_rate_ewma_event", "alarm_rate_static_event"]
    summary = []
    for (scenario, condition), g in runs.groupby(["scenario", "condition"]):
        row = {"scenario": scenario, "condition": condition, "n_seeds": len(g)}
        for m in metrics:
            row[f"{m}_mean"] = g[m].mean()
            row[f"{m}_ci95"] = ci95(g[m])
        summary.append(row)
    summary = pd.DataFrame(summary)
    summary.to_csv("summary_tables.csv", index=False)
    print(f"summary_tables.csv: {len(summary)} baris")

    # ------------------------------------------------ uji statistik
    # Wilcoxon signed-rank berpasangan per seed: combined vs none,
    # dan masing-masing mitigasi tunggal vs none, untuk loss sah.
    stat_rows = []
    for scenario in SCENARIOS:
        sub = runs[runs.scenario == scenario]
        base = sub[sub.condition == "none"].sort_values("seed")
        for cond in ["rate_limit", "reroute", "combined"]:
            other = sub[sub.condition == cond].sort_values("seed")
            for metric in ["legit_packet_loss_pct", "legit_throughput_mbps",
                           "legit_latency_ms"]:
                a, b = base[metric].values, other[metric].values
                if np.allclose(a, b):
                    stat, p = np.nan, 1.0
                else:
                    stat, p = stats.wilcoxon(a, b)
                stat_rows.append({
                    "scenario": scenario, "comparison": f"{cond} vs none",
                    "metric": metric, "test": "Wilcoxon signed-rank (paired by seed)",
                    "n_pairs": len(a), "statistic": stat, "p_value": p,
                    "mean_none": a.mean(), "mean_condition": b.mean(),
                })
    pd.DataFrame(stat_rows).to_csv("stats_tests.csv", index=False)
    print(f"stats_tests.csv: {len(stat_rows)} baris")

    make_figures(df, runs, summary)
    print(f"Selesai dalam {time.time() - t0:.1f} detik")


def make_figures(df, runs, summary):
    # ---- Figur 1: entropy time series UDP high, seed 1, combined vs none
    fig, ax = plt.subplots(figsize=(7, 3.6))
    for cond, style in [("none", "--"), ("combined", "-")]:
        g = df[(df.scenario == "udp_flood_high") & (df.condition == cond)
               & (df.seed == 1)]
        ax.plot(g.window, g.entropy_dst_ip, style, lw=1.4,
                label=f"Entropy dst IP ({cond})")
        if cond == "combined":
            ax.plot(g.window, g.ewma_threshold, ":", color="tab:red", lw=1.2,
                    label="EWMA threshold (combined)")
    ax.axhline(4.0, color="tab:gray", lw=1.0, ls="-.",
               label="Static threshold (4.0 bit)")
    ax.axvspan(EVENT_START, EVENT_END, color="tab:red", alpha=0.07)
    ax.text(EVENT_START + 1, ax.get_ylim()[1] * 0.96, "UDP flood (high)",
            fontsize=8, va="top")
    ax.set_xlabel("Time window (s)")
    ax.set_ylabel("Shannon entropy of dst IP (bit)")
    ax.set_title("Destination-IP entropy: normal -> attack -> mitigation")
    ax.legend(fontsize=7.5, loc="lower left")
    fig.tight_layout()
    fig.savefig("figures/fig1_entropy_timeseries_udp_high.png")
    plt.close(fig)

    # ---- Figur 2: ablasi loss/throughput/latency pada serangan high
    attack_high = ["udp_flood_high", "syn_flood_high", "icmp_flood_high"]
    cond_labels = {"none": "None", "rate_limit": "Rate limit",
                   "reroute": "Reroute", "combined": "Combined"}
    fig, axes = plt.subplots(1, 3, figsize=(9, 3.4), sharex=True)
    panels = [("legit_packet_loss_pct", "Legit packet loss (%)"),
              ("legit_throughput_mbps", "Legit throughput (Mbps)"),
              ("legit_latency_ms", "Legit latency (ms)")]
    x = np.arange(len(attack_high))
    width = 0.2
    for ax, (metric, ylabel) in zip(axes, panels):
        for i, cond in enumerate(CONDITIONS):
            means, errs = [], []
            for sc in attack_high:
                r = summary[(summary.scenario == sc)
                            & (summary.condition == cond)].iloc[0]
                means.append(r[f"{metric}_mean"])
                errs.append(r[f"{metric}_ci95"])
            ax.bar(x + (i - 1.5) * width, means, width, yerr=errs,
                   capsize=2, label=cond_labels[cond])
        ax.set_xticks(x)
        ax.set_xticklabels(["UDP\nhigh", "SYN\nhigh", "ICMP\nhigh"], fontsize=8)
        ax.set_ylabel(ylabel)
    axes[0].legend(fontsize=7.5)
    fig.suptitle("Ablation under high-intensity attacks (mean, 95% CI, n=12 seeds)")
    fig.tight_layout()
    fig.savefig("figures/fig2_ablation_loss_throughput_latency.png")
    plt.close(fig)

    # ---- Figur 3: detection rate vs false positive rate
    # DR: rata-rata semua skenario serangan (kondisi none, agar deteksi
    # tidak tertutup mitigasi). FPR: jendela normal + flash crowd event.
    atk = runs[(runs.condition == "none")
               & (~runs.scenario.isin(["normal", "flash_crowd"]))]
    flash = runs[(runs.condition == "none") & (runs.scenario == "flash_crowd")]
    labels = ["Static\nthreshold", "EWMA\nadaptive"]
    dr = [atk.detection_rate_static.mean() * 100,
          atk.detection_rate_ewma.mean() * 100]
    dr_err = [ci95(atk.detection_rate_static) * 100,
              ci95(atk.detection_rate_ewma) * 100]
    fpr_normal = [atk.fp_rate_static_normal.mean() * 100,
                  atk.fp_rate_ewma_normal.mean() * 100]
    fpr_flash = [flash.alarm_rate_static_event.mean() * 100,
                 flash.alarm_rate_ewma_event.mean() * 100]
    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    x = np.arange(2)
    w = 0.26
    ax.bar(x - w, dr, w, yerr=dr_err, capsize=3, label="Detection rate (attacks)")
    ax.bar(x, fpr_normal, w, label="False positive rate (normal windows)")
    ax.bar(x + w, fpr_flash, w, label="Alarm rate during flash crowd")
    for xi, vals in zip(x, zip(dr, fpr_normal, fpr_flash)):
        for off, v in zip([-w, 0, w], vals):
            ax.text(xi + off, v + 1.5, f"{v:.1f}%", ha="center", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Rate (%)")
    ax.set_ylim(0, 115)
    ax.set_title("Detection rate vs false positives: static vs EWMA threshold")
    ax.legend(fontsize=8, loc="center left")
    fig.tight_layout()
    fig.savefig("figures/fig3_detection_vs_false_positive.png")
    plt.close(fig)
    print("Figur: fig1, fig2, fig3 tersimpan di figures/")


if __name__ == "__main__":
    main()
