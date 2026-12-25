# Entropy-based DDoS detection and mitigation for SD-WAN traffic management

Reproducibility package for the manuscript *"Entropy-based DDoS detection and
mitigation for SD-WAN traffic management"* by Zuki Pristiantoro Putro,
Hesmi Aria Yanti, and Syifa Nurgaida Yutia (Department of Information
Technology, School of Computing, Telkom University, Jakarta, Indonesia),
prepared for Jurnal RESTI.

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
  with combined rate limiting and rerouting (Wilcoxon per seed,
  p = 0.0005).
- Two-stage detector: 100% detection across 9 attack scenarios, 0%
  flash-crowd alarm rate, 0% false-positive rate on normal traffic.
- Flash crowd: legitimate loss 51.65% (single-stage combined mitigation)
  down to 0.51% (two-stage), with rate limiting never activating.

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
- `docs/REPORT.md` — full experiment report (in Indonesian), including the
  port-entropy addendum and all limitations.

Figures are included as SVG (embedded raster) so they render on GitHub;
the experiment scripts regenerate the original 300 dpi PNG figures.

## Reproduce

Requirements: Python 3.10+ with numpy, pandas, scipy, matplotlib.

```bash
cd simulator && python3 run_experiments.py
cd ../port-entropy && python3 run_port_entropy.py
```

Seeds and parameters are fixed in the scripts and documented in each
folder's README; rerunning regenerates the dataset, tables, and figures.

## Limitations (stated plainly)

- All reported numbers come from a **synthetic, window-aggregate
  simulator**, not from Mininet, Wireshark captures, or a public dataset.
  The 100% detection rate is an optimistic upper bound of this model.
- The traffic generator has zero legitimate ICMP baseline, so the
  ICMP-share separation is not yet validated on real traffic.
- Flash crowds to a single service port and random-port attacks are not
  modelled; mitigation is idealised.
- Packet-level (Mininet) validation is still pending, and the
  CIC-DDoS2019 flow-level validation only partially supports the
  detector (alert stage yes, port-entropy confirmation no; see
  `cic-ddos2019/RESULTS.md`).

## Funding

This research was funded by the Directorate of Research and Community
Service (PPM) of Telkom University through the Beginner Lecturer Research
Scheme (Skema Penelitian Dosen Pemula), grant number
6692/LIT06/PPM-LIT/2026.
