"""Download CI-Repair-Bench (565 real GitHub Actions failures) into data/cirb.parquet.

The data is not copied into this repository; it is fetched from its published location.
usage: python eval/fetch_data.py
"""
import os
import urllib.request

URL = "https://huggingface.co/datasets/ci-benchmark-user/ci-repair-bench/resolve/main/ci_repair_dataset.parquet"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "cirb.parquet")

if __name__ == "__main__":
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    if os.path.exists(OUT):
        print(f"{OUT} already present")
    else:
        print(f"downloading {URL}")
        urllib.request.urlretrieve(URL, OUT + ".part")
        os.replace(OUT + ".part", OUT)
        print(f"saved {OUT} ({os.path.getsize(OUT) / 1e6:.0f} MB)")
