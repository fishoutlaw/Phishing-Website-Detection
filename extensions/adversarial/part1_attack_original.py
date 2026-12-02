"""
PART 1 - Does the ORIGINAL detector survive an attacker?

Run from the repository root:
    python extensions/adversarial/part1_attack_original.py

  1. Reproduce the original model exactly (5.urldata.csv, 16 features, 80/20 split,
     XGBoost learning_rate=0.4 max_depth=7, Random Forest max_depth=5).
  2. Greedy black-box evasion: the attacker changes up to k of the features it controls
     (URL string, and optionally page HTML). Domain-reputation features are never touched.
  3. Analysis: why it breaks (single-feature effect, collisions with legitimate vectors).

Outputs -> extensions/adversarial/results/part1_*
"""

import json
import os
import sys
import warnings
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from evasion import detection_curve, greedy_evasion                 # noqa: E402
from threat_model import FEATURE_VALUES, SCENARIOS                  # noqa: E402

warnings.filterwarnings("ignore", message="X does not have valid feature names")

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
DATA = os.path.join(REPO, "DataFiles", "5.urldata.csv")
OUT = os.path.join(HERE, "results")
SEED = 0          # same seed as the team notebook (shuffle, models)
SPLIT_SEED = 12   # original 80/20 split
BUDGET = 5


def metrics(name, model, X, y):
    pred, proba = model.predict(X), model.predict_proba(X)[:, 1]
    return {"model": name, "accuracy": accuracy_score(y, pred), "precision": precision_score(y, pred),
            "recall (detection rate)": recall_score(y, pred), "f1": f1_score(y, pred),
            "roc_auc": roc_auc_score(y, proba)}


def main():
    os.makedirs(OUT, exist_ok=True)

    # 1. Reproduce
    data = pd.read_csv(DATA).drop(columns=["Domain"])
    data = data.sample(frac=1, random_state=SEED).reset_index(drop=True)
    y, X = data["Label"], data.drop(columns=["Label"])
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=SPLIT_SEED)
    models = {
        "XGBoost": XGBClassifier(learning_rate=0.4, max_depth=7, random_state=SEED).fit(X_train, y_train),
        "Random Forest": RandomForestClassifier(max_depth=5, random_state=SEED).fit(X_train, y_train),
    }
    clean = pd.DataFrame([metrics(n, m, X_test, y_test) for n, m in models.items()]).round(4)
    print("Reproduced original models (clean test set):\n" + clean.to_string(index=False))

    # 2. Attack
    X_phish = X_test[y_test == 1].reset_index(drop=True)
    curves, usage = [], {}
    for name, model in models.items():
        for scenario, feats in SCENARIOS.items():
            X_adv, n_changes, changed = greedy_evasion(model, X_phish, feats, BUDGET)
            for k, r in enumerate(detection_curve(n_changes, BUDGET)):
                curves.append({"model": name, "scenario": scenario, "k": k, "detection_rate": r})
            if name == "XGBoost":
                ok = n_changes <= BUDGET
                usage[scenario] = Counter(f for c, e in zip(changed, ok) if e for f in c)
                if scenario == "URL + HTML (Tier 1+2)":
                    X_adv_xgb, evaded = X_adv, ok
    curves = pd.DataFrame(curves).round(4)

    # 3. Why?
    base = models["XGBoost"]
    single = []
    for f in SCENARIOS["URL + HTML (Tier 1+2)"]:
        if f == "URL_Depth":
            continue
        for v in FEATURE_VALUES[f]:
            Xc = X_phish.copy()
            Xc[f] = v
            single.append({"feature": f, "set_to": v, "detection_rate": float(base.predict(Xc).mean())})
    legit = set(map(tuple, X_train[y_train == 0].to_numpy(float)))
    analysis = {
        "legit_train_urls_with_URL_Length_1 (len>=54)": float(X_train[y_train == 0].URL_Length.mean()),
        "phish_train_urls_with_URL_Length_1 (len>=54)": float(X_train[y_train == 1].URL_Length.mean()),
        "clean_phish_test_vectors_identical_to_a_legit_train_vector":
            float(np.mean([tuple(r) in legit for r in X_phish.to_numpy(float)])),
        "evaded_phish_vectors_identical_to_a_legit_train_vector":
            float(np.mean([tuple(r) in legit for r in X_adv_xgb[evaded].to_numpy(float)])),
    }

    # Save
    clean.to_csv(os.path.join(OUT, "part1_clean_metrics.csv"), index=False)
    curves.to_csv(os.path.join(OUT, "part1_evasion_curves.csv"), index=False)
    pd.DataFrame(single).round(4).to_csv(os.path.join(OUT, "part1_single_feature_effect.csv"), index=False)
    with open(os.path.join(OUT, "part1_summary.json"), "w", encoding="utf-8") as f:
        json.dump({"seed": SEED, "split_seed": SPLIT_SEED, "budget": BUDGET, "clean": clean.to_dict("records"),
                   "analysis": analysis, "feature_usage_xgboost": {s: dict(u) for s, u in usage.items()}},
                  f, indent=2)
    plot_curves(curves)
    plot_usage(usage["URL + HTML (Tier 1+2)"])

    xg = curves[(curves.model == "XGBoost") & (curves.scenario == "URL + HTML (Tier 1+2)")]
    print("\nXGBoost detection under attack (URL + HTML):",
          ", ".join(f"k={r.k}: {r.detection_rate:.1%}" for r in xg.itertuples()))
    print("Analysis:", json.dumps(analysis, indent=2))
    print(f"Saved to {OUT}")


def plot_curves(curves):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8), sharey=True)
    for ax, scenario in zip(axes, SCENARIOS):
        for model, color, marker in [("XGBoost", "#d62728", "o"), ("Random Forest", "#ff7f0e", "s")]:
            d = curves[(curves.scenario == scenario) & (curves.model == model)]
            ax.plot(d.k, d.detection_rate * 100, color=color, marker=marker, lw=2, label=model)
            for r in d.itertuples():
                if model == "XGBoost" and r.k <= 2:
                    ax.annotate(f"{r.detection_rate:.0%}", (r.k, r.detection_rate * 100),
                                textcoords="offset points", xytext=(8, 6), color=color, fontsize=10)
        ax.set_title(f"Attacker changes: {scenario}")
        ax.set_xlabel("Max number of features changed by attacker (k)")
        ax.set_xticks(range(BUDGET + 1))
        ax.set_ylim(0, 100)
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("Phishing detection rate (%)")
    axes[0].legend(loc="upper right")
    fig.suptitle("Original detector under greedy evasion attack", fontweight="bold")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "part1_evasion_curves.png"), dpi=200)
    plt.close(fig)


def plot_usage(usage):
    items = sorted(usage.items(), key=lambda kv: kv[1])
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.barh([k for k, _ in items], [v for _, v in items], color="#d62728")
    ax.set_xlabel("Number of successful evasions that changed this feature")
    ax.set_title("Which features did the attacker change? (XGBoost)")
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "part1_feature_usage.png"), dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    main()
