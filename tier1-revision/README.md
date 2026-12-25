# Tier 1 revision experiments — SDWAN_RESTI (25 Dec 2026)

Experiments addressing the Tier-1 (validity) findings of the external
review of the manuscript.
Old results are untouched; oracle mode replicates them exactly
(max |diff| = 0.0 on legitimate loss for the checked scenarios).

## Files

- `tier1_sim.py` — simulator variant: oracle vs non-oracle mitigation,
  single-port flash crowd, legitimate ICMP baseline.
- `run_tier1.py` — experiments 1–3 (seed 1–12). Outputs
  `exp1_nonoracle.csv`, `exp1_stats.csv`, `exp2_single_port_flash.csv`,
  `exp3_legit_icmp.csv`, `run_log.txt`.
- `cic_flow_confirm.py` — experiment 4, flow-level confirmation analogue
  on the existing CIC-DDoS2019 windows
  (`../cic-ddos2019/results/two_stage_windows.csv`). Outputs
  `exp4_cic_flow_confirm.csv`, `exp4_cic_sensitivity.csv`.
- `REPORT.md` — results and manuscript recommendations (Indonesian).

## Key definitions

- **Non-oracle**: on alert, the whole dominant-destination aggregate
  (legitimate + attack, inseparable operationally) is rerouted with the
  same QoS shares (30% MPLS / 50% broadband / 20% LTE); legitimate
  traffic to other destinations stays on MPLS. On confirmation, the
  10 Mbps cap applies to the dominant-destination aggregate and is
  split proportionally to offered Mbps (FIFO aggregate assumption), so
  legitimate traffic to the victim is capped by the same factor.
  The dominant destination is assumed identifiable as the most frequent
  observed destination IP; only the legitimate-vs-attack separation
  inside that aggregate is removed.
- **Single-port flash crowd**: 60% of legitimate flash traffic goes to
  one popular IP and one service port.
- **Legitimate ICMP**: 0/1/5/15% of legitimate packets are ICMP
  (a priori levels), excluded from the port distribution; aggregate
  legitimate rate/size unchanged.
- **CIC flow confirmation**: confirm if TCP/UDP destination-port
  entropy exceeds median + 3·1.4826·MAD of pure-benign windows
  (≥10 flows), or ICMP flow share > 10%; alert unchanged.

## Rerun

```bash
python3 run_tier1.py
python3 cic_flow_confirm.py
```
