# Entropy-based DDoS detection and mitigation for SD-WAN traffic management

Reproducibility package for the manuscript *"Entropy-based DDoS detection and
mitigation for SD-WAN traffic management"* by Zuki Pristiantoro Putro,

## Method in brief

A two-stage entropy detector coupled to closed-loop mitigation:

1. **Alert stage** — a drop in destination-IP Shannon entropy below an
   adaptive EWMA threshold (alpha = 0.05, k = 3, calibrated on normal
   traffic only) triggers QoS-aware rerouting of legitimate traffic across
   alternative SD-WAN links.
2. **Confirmation stage** — collapse of TCP/UDP destination-port entropy,
   or an ICMP packet share above 10%, confirms an attack and activates
   rate limiting.

The two-stage design exists because destination-IP entropy alone cannot
distinguish a legitimate flash crowd from a flood: in our experiments it
alarmed on 100% of flash-crowd windows and the combined mitigation then
harmed legitimate traffic (51.65% loss). Port entropy stays normal during
a flash crowd but collapses under UDP/SYN floods; ICMP has no ports, so
ICMP floods are confirmed by packet share instead.

## Headline results (synthetic simulation)

528 runs (11 scenarios x 4 mitigation ablations x 12 seeds), labelled
synthetic dataset of 63,360 one-second windows:

- High-intensity UDP/SYN/ICMP floods: legitimate packet loss fell from
  54.83% / 71.56% / 61.17% without mitigation to 1.07% / 1.34% / 1.17%
  with combined rate limiting and rerouting under oracle separation
  (perfect legitimate-vs-attack separation; an upper bound). In the
  operational non-oracle mode (see `tier1-revision/`), where rerouting
  and the rate cap apply to the whole dominant-destination aggregate,
  high-intensity loss is 4.22% / 3.90% / 4.36% (Wilcoxon per seed,
  p = 0.0005 against no mitigation).
- Two-stage detector: 100% detection across 9 attack scenarios, 0%
  confirmed alarm rate for the multi-port flash crowd, 0% false-positive
  rate on normal traffic.
- Flash crowd: legitimate loss 51.65% (single-stage combined mitigation)
  down to 0.51% (two-stage oracle) and 0.46% (two-stage non-oracle),
  with rate limiting never activating.

## Tier 1 revision experiments

`tier1-revision/` holds the validity experiments run after external
review (code, result CSVs, and `REPORT.md` in Indonesian):

- **Non-oracle mitigation** (no ground-truth labels): high-intensity
  legitimate loss 3.90–4.36%, versus 1.07–1.34% for the oracle upper
  bound and 54.83–71.56% with no mitigation.
- **Single-port flash crowd (negative):** a legitimate flash crowd
  concentrated on one service port is falsely confirmed in 100% of
  windows; rate limiting then raises legitimate loss to 52.99%, worse
  than no mitigation (20.65%). Reroute-only stays safe (0.46%). The
  detector cannot distinguish this case from an attack.
- **Legitimate ICMP baseline:** 1% and 5% baselines are safe, but at
  15% (above the 10% ICMP-share confirmation threshold) the flash
  crowd is falsely confirmed in 100% of windows and loss reaches
  52.95%. The absolute threshold is a cliff; it is valid only when the
  target network's legitimate ICMP baseline stays below it.
- **CIC-DDoS2019 flow-level confirmation analogue (mixed):** confirming
  on *rising* destination-port entropy raises Syn detection from 2.9%
  to 90.0% and UDP-lag to 42.6%, but Portmap (4.0%), UDPLag (1.7%),
  and WebDDoS (0%) still fail, and the signal is confounded by the
  number of flows per window. It is not general validation.

## Repository layout

- `simulator/` — Python SD-WAN simulator (3 WAN links, 350 Mbps aggregate),
  experiment runner, labelled synthetic dataset (63,360 rows, stored as
  `dataset_synthetic_part1.csv` … `dataset_synthetic_part3.csv` because of
  upload size limits; reassemble with
  `head -1 simulator/dataset_synthetic_part1.csv > simulator/dataset_synthetic.csv && tail -n +2 -q simulator/dataset_synthetic_part*.csv >> simulator/dataset_synthetic.csv`),
  summary tables, statistics, figures.
- `port-entropy/` — detector-variant study (destination-IP only, port
  only, AND, OR, two-stage), mitigation-policy rerun, sensitivity tables,
  figures.
- `mininet/` — Mininet/OVS packet-level validation package (topology,
  hping3/iperf3 scenarios, detector, tc-based mitigation). **Not yet
  tested end-to-end**; see `mininet/README.md` for the smoke test.
- `cic-ddos2019/` — validation on a CIC-DDoS2019 subset (mirror of the
  CIC/UNB dataset; cite Sharafaldin et al., ICCST 2019,
  DOI 10.1109/CCST.2019.8888419): download and analysis scripts, results
  in `cic-ddos2019/RESULTS.md`, and the complete 03-11/Portmap.csv
  split into 17 CSV parts under `cic-ddos2019/data/03-11/` (part00 as 00a/00b)
  (reassemble with `cat cic-ddos2019/data/03-11/Portmap_part*.csv > Portmap.csv`).
  The alert stage (destination-IP entropy collapse) transferred
  partially; the port-entropy confirmation did not transfer to
  flow-level CIC records — see RESULTS.md for the honest numbers.
- `tier1-revision/` — Tier 1 validity experiments: non-oracle
  mitigation, single-port flash crowd, legitimate ICMP baseline, and
  the CIC flow-level confirmation analogue (see section above).
- `docs/REPORT.md` — full experiment report (in Indonesian), including the
  port-entropy addendum and all limitations.

Figures are included as SVG (embedded raster) so they render on GitHub;
the experiment scripts regenerate the original 300 dpi PNG figures.

## Reproduce

Requirements: Python 3.10+ with numpy, pandas, scipy, matplotlib.

```bash
cd simulator && python3 run_experiments.py
cd ../port-entropy && python3 run_port_entropy.py
cd ../tier1-revision && python3 run_tier1.py && python3 cic_flow_confirm.py
```

Seeds and parameters are fixed in the scripts and documented in each
folder's README; rerunning regenerates the dataset, tables, and figures.

## Limitations (stated plainly)

- All reported numbers come from a **synthetic, window-aggregate
  simulator**, not from Mininet, Wireshark captures, or a public dataset.
  The 100% detection rate is an optimistic upper bound of this model.
- The original traffic generator has zero legitimate ICMP baseline;
  `tier1-revision/` tests 1%/5%/15% baselines and shows the 10%
  ICMP-share threshold fails at 15%, but real-traffic validation is
  still pending.
- Flash crowds to a single service port are now modeled in
  `tier1-revision/` and the detector fails on them (see above);
  random-port attacks are not modeled, and mitigation is idealized.
- Packet-level (Mininet) validation is still pending, and the
  CIC-DDoS2019 flow-level validation only partially supports the
  detector (alert stage yes, port-entropy confirmation no; see
  `cic-ddos2019/RESULTS.md`).


