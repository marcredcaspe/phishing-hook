"""
Data acquisition and cleaning.

Loads the six public corpora that make up the Phishing Email Dataset
(Al-Subaiey et al., 2024), harmonises them into one schema, removes empty and
duplicate messages, and saves a single clean file used by every later step.

Label convention (kept from the original dataset):
    1 = phishing / malicious (phishing, fraud/scam, spam campaigns)
    0 = legitimate (ham)
"""
from __future__ import annotations

import re
import subprocess
import sys

import pandas as pd

from . import config

UNIFIED_COLUMNS = ["source", "sender", "subject", "body", "label"]


def download_dataset() -> None:
    """Clone the public dataset into data/raw/ if it is not there yet."""
    target = config.DATA_RAW / "Phishing-Email-Dataset"
    if (target / "CEAS_08.csv").exists():
        print(f"[data] dataset already present at {target}")
        return
    print(f"[data] cloning {config.DATASET_GIT_URL} ...")
    subprocess.run(
        ["git", "clone", "--depth", "1", config.DATASET_GIT_URL, str(target)],
        check=True,
    )


def _raw_dir():
    return config.DATA_RAW / "Phishing-Email-Dataset"


def load_raw_corpora() -> pd.DataFrame:
    """Read every corpus and stack them into one DataFrame with a common schema."""
    frames = []
    for name, filename in config.CORPORA.items():
        path = _raw_dir() / filename
        df = pd.read_csv(path)
        df["source"] = name
        for col in ("sender", "subject", "body"):
            if col not in df.columns:
                df[col] = ""          # Enron and Ling have no sender column
        frames.append(df[UNIFIED_COLUMNS])
    data = pd.concat(frames, ignore_index=True)
    return data


_WS = re.compile(r"\s+")


def _norm_for_dedupe(text: str) -> str:
    return _WS.sub(" ", str(text).lower()).strip()


def clean(data: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Clean the merged data and return (clean_df, cleaning_log)."""
    log = {"raw_rows": int(len(data))}

    data = data.copy()
    data["label"] = pd.to_numeric(data["label"], errors="coerce")
    data = data[data["label"].isin([0, 1])]
    data["label"] = data["label"].astype(int)
    log["after_label_check"] = int(len(data))

    for col in ("sender", "subject", "body"):
        data[col] = data[col].fillna("").astype(str).str.strip()

    data = data[data["body"].str.len() >= 10]           # empty / near-empty bodies
    log["after_empty_body_removal"] = int(len(data))

    key = (data["subject"].map(_norm_for_dedupe) + " || " + data["body"].map(_norm_for_dedupe))
    data = data.assign(_key=key)

    # Messages that appear with BOTH labels are ambiguous -> drop them entirely.
    label_per_key = data.groupby("_key")["label"].nunique()
    conflicting = set(label_per_key[label_per_key > 1].index)
    log["conflicting_label_messages"] = int(data["_key"].isin(conflicting).sum())
    data = data[~data["_key"].isin(conflicting)]

    data = data.drop_duplicates("_key").drop(columns="_key")
    log["after_deduplication"] = int(len(data))

    data = data.sample(frac=1.0, random_state=config.RANDOM_STATE).reset_index(drop=True)
    data.insert(0, "email_id", range(1, len(data) + 1))
    log["final_rows"] = int(len(data))
    log["final_phishing"] = int(data["label"].sum())
    log["final_legitimate"] = int((data["label"] == 0).sum())
    return data, log


def load_clean(rebuild: bool = False) -> pd.DataFrame:
    """Return the clean dataset, building it from the raw corpora if needed."""
    if config.CLEAN_DATA_FILE.exists() and not rebuild:
        df = pd.read_csv(config.CLEAN_DATA_FILE, keep_default_na=False)
        df["label"] = df["label"].astype(int)
        return df
    download_dataset()
    data, log = clean(load_raw_corpora())
    data.to_csv(config.CLEAN_DATA_FILE, index=False, compression="gzip")
    print("[data] cleaning log:", log)
    return data


if __name__ == "__main__":
    rebuild = "--rebuild" in sys.argv
    df = load_clean(rebuild=rebuild)
    print(df.groupby(["source", "label"]).size().unstack(fill_value=0))
