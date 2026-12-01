"""Redraw the evaluation figures from the saved model and result tables (no retraining).

Run:  python -m src.regenerate_figures
"""
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from . import config
from .data_loader import load_clean
from .threat_analysis import get_features
from .train import build_matrix, plot_loco, plot_robustness, plot_threshold, plot_tiers


def main():
    df = load_clean()
    X = build_matrix(df, get_features(df)); y = df.label.values
    strat = (df.source + "_" + df.label.astype(str)).values
    _, Xte, _, yte = train_test_split(X, y, test_size=config.TEST_SIZE, stratify=strat, random_state=config.RANDOM_STATE)
    bundle = joblib.load(config.FINAL_MODEL_FILE)
    s = bundle["pipeline"].predict_proba(Xte)[:, 1]
    plot_threshold(yte, s, bundle["meta"]["threshold"])
    plot_tiers(yte, s)
    rob = pd.read_csv(config.TABLES_DIR / "robustness.csv")
    fpr = pd.read_csv(config.TABLES_DIR / "robustness_fpr.csv").iloc[0].to_dict()
    plot_robustness(rob, fpr)
    plot_loco(pd.read_csv(config.TABLES_DIR / "leave_one_corpus_out.csv"))
    print("figures regenerated")


if __name__ == "__main__":
    main()
