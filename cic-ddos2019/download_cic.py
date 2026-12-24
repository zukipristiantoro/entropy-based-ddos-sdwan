#!/usr/bin/env python3
"""Download the CIC-DDoS2019 subset used for validation.

Primary source named by the authors: Kaggle mirror dhoogla/cicddos2019
(CC BY-NC-SA 4.0 on its Kaggle page) via kagglehub:

    pip install kagglehub
    python -c "import kagglehub; print(kagglehub.dataset_download('dhoogla/cicddos2019'))"

On the machine where this package was prepared, kaggle.com was blocked
by the network proxy, so the identical per-attack CICFlowMeter CSVs
were fetched from the Hugging Face mirror baalajimaestro/CICDDoS2019.
This script reproduces that fallback download (subset only, ~1.14 GB).

Dataset: CIC-DDoS2019, Canadian Institute for Cybersecurity, UNB.
Redistribution permitted with citation: Sharafaldin et al., ICCST 2019,
DOI 10.1109/CCST.2019.8888419.
"""
import os
import urllib.request

BASE = "https://huggingface.co/datasets/baalajimaestro/CICDDoS2019/resolve/main/"
FILES = ["03-11/Portmap.csv", "03-11/UDPLag.csv",
         "01-12/Syn.csv", "01-12/UDPLag.csv"]

if __name__ == "__main__":
    for rel in FILES:
        dest = os.path.join("data", rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if os.path.exists(dest):
            print("skip", dest)
            continue
        print("downloading", rel)
        urllib.request.urlretrieve(BASE + rel, dest)
    print("done")
