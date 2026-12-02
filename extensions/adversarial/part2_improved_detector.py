"""
PART 2 - Improved, attack-aware phishing URL detector.

Run from the repository root:
    python extensions/adversarial/part2_improved_detector.py

Fair comparison: both detectors use the SAME raw URLs, the SAME split, the SAME classifier
(XGBoost, original hyper-parameters) and the SAME URL-rewriting attack. Only the features differ.

  Original : the 8 address-bar features of the original project (original code, unmodified)
  Improved : our 23 numeric lexical features (url_features.py)
             + path-invariance augmentation: 10% of the training phishing URLs are copied with the
               path of a random legitimate training URL (still labelled phishing). This teaches the
               model that a "normal-looking path" is not proof that a site is legitimate.

Attack at test time: greedy URL rewriting (url_attack.py). The legitimate paths the attacker
copies come from TEST legitimate URLs, never seen by the defender.

Data (from the repo's DataFiles/, same sources as the original project)
  legitimate: 1.Benign_list_big_final.csv (UNB ISCX-URL-2016)   phishing: 2.online-valid.csv (PhishTank)
  - scheme and 'www.' removed (collection artefacts: 46% of phishing vs 5% of legit URLs use https)
  - at most 40 URLs per host, then 5,000 legit + 5,000 phishing (like the original)
  - 80/20 split BY HOST: no website appears in both train and test (otherwise the model just
    memorises the ~300 legitimate websites and accuracy is inflated)
  - repeated for 5 different host splits; mean and std are reported

Outputs -> extensions/adversarial/results/part2_*
"""

import json
import os
import sys
import time
import warnings
from urllib.parse import urlparse

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from url_attack import greedy_url_attack                                   # noqa: E402
from url_features import (IMPROVED_FEATURE_NAMES, canonicalize,            # noqa: E402
                          improved_url_features, original_url_features)

warnings.filterwarnings("ignore")
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(HERE, "results")
SEED, CAP, N_PER_CLASS, BUDGET = 12, 40, 5000, 3
AUG_FRACTION = 0.10                     # chosen setting
TRADEOFF_FRACTIONS = [0.0, 0.05, 0.10, 0.20, 0.35, 1.0]
SPLIT_SEEDS = [12, 13, 14, 15, 16]



def load_urls():
    b = pd.read_csv(os.path.join(REPO, "DataFiles", "1.Benign_list_big_final.csv"),
                    header=None, names=["url"]).assign(label=0)
    p = pd.read_csv(os.path.join(REPO, "DataFiles", "2.online-valid.csv"))[["url"]].assign(label=1)
    d = pd.concat([b, p])
    d["url"] = d.url.astype(str).map(canonicalize)
    d = d.drop_duplicates("url")
    d["host"] = d.url.map(lambda u: urlparse(u).netloc.lower())
    d = d.sample(frac=1, random_state=SEED)
    d = d[d.groupby("host").cumcount() < CAP]
    d = pd.concat([d[d.label == 0].sample(N_PER_CLASS, random_state=SEED),
                   d[d.label == 1].sample(N_PER_CLASS, random_state=SEED)]).reset_index(drop=True)
    return d


def tail(u):
    parts = u.split("/", 3)
    return "/" + parts[3] if len(parts) > 3 else "/"


class Detector:
    """XGBoost (original hyper-parameters) on a feature extractor, with optional augmentation."""

    def __init__(self, extractor, aug_fraction=0.0):
        self.extractor, self.aug_fraction = extractor, aug_fraction

    def feats(self, urls):
        return np.array([self.extractor(u) for u in urls], dtype=float)

    def score(self, urls):
        return self.model.predict_proba(self.feats(urls))[:, 1]

    def fit(self, urls, labels, legit_tail_pool, seed):
        urls, labels = list(urls), list(labels)
        if self.aug_fraction > 0:
            rng = np.random.default_rng(seed)
            phish = [u for u, l in zip(urls, labels) if l == 1]
            chosen = [u for u in phish if rng.random() < self.aug_fraction]
            for u in chosen:
                host_part = "/".join(u.split("/", 3)[:3])
                urls.append(host_part + rng.choice(legit_tail_pool))
                labels.append(1)
        y = np.array(labels)
        w = np.where(y == 1, (y == 0).sum() / (y == 1).sum(), 1.0)    # keep classes balanced
        self.model = XGBClassifier(learning_rate=0.4, max_depth=7, random_state=SEED).fit(
            self.feats(urls), y, sample_weight=w)
        return self


DETECTORS = {
    "Original URL features": lambda: Detector(original_url_features),
    "Improved features (no augmentation)": lambda: Detector(improved_url_features),
    "Improved features + path-invariance aug. (ours)": lambda: Detector(improved_url_features, AUG_FRACTION),
}


def evaluate(det, dte, test_phish, attack_tails):
    proba = det.score(dte.url.tolist())
    pred = (proba >= 0.5).astype(int)
    n_steps, _ = greedy_url_attack(det.score, test_phish, attack_tails, BUDGET)
    row = {"accuracy": accuracy_score(dte.label, pred), "precision": precision_score(dte.label, pred),
           "recall (detection rate)": recall_score(dte.label, pred), "f1": f1_score(dte.label, pred),
           "roc_auc": roc_auc_score(dte.label, proba)}
    for k in range(BUDGET + 1):
        row[f"detection_under_attack_k{k}"] = float(np.mean(n_steps > k))
    return row


def main():
    os.makedirs(OUT, exist_ok=True)
    d = load_urls()
    print(f"URLs: {len(d)} ({d.groupby('label').host.nunique().to_dict()} distinct hosts per class)")
    rows, tradeoff = [], []
    for s in SPLIT_SEEDS:
        tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=s).split(d, groups=d.host))
        dtr, dte = d.loc[tr], d.loc[te]
        train_pool = dtr[dtr.label == 0].url.map(tail).unique()            # defender's augmentation pool
        attack_tails = (dte[dte.label == 0].url.map(tail).drop_duplicates()  # attacker copies UNSEEN legit paths
                        .sample(30, random_state=s).tolist())
        test_phish = dte[dte.label == 1].url.tolist()
        for name, make in DETECTORS.items():
            row = {"split_seed": s, "model": name,
                   **evaluate(make().fit(dtr.url, dtr.label, train_pool, s), dte, test_phish, attack_tails)}
            rows.append(row)
            print(f"[split {s}] {name:48s} acc={row['accuracy']:.3f} f1={row['f1']:.3f} "
                  f"attacked(k={BUDGET})={row[f'detection_under_attack_k{BUDGET}']:.3f}")
        for fr in TRADEOFF_FRACTIONS:
            r = evaluate(Detector(improved_url_features, fr).fit(dtr.url, dtr.label, train_pool, s),
                         dte, test_phish, attack_tails)
            tradeoff.append({"split_seed": s, "aug_fraction": fr, **r})

    tradeoff = pd.DataFrame(tradeoff)
    tradeoff.round(4).to_csv(os.path.join(OUT, "part2_tradeoff_per_split.csv"), index=False)
    plot_tradeoff(tradeoff, pd.DataFrame(rows))

    per_split = pd.DataFrame(rows)
    per_split.round(4).to_csv(os.path.join(OUT, "part2_per_split.csv"), index=False)
    metric_cols = [c for c in per_split.columns if c not in ("split_seed", "model")]
    agg = per_split.groupby("model", sort=False)[metric_cols].agg(["mean", "std"])
    agg.columns = [f"{a} ({b})" for a, b in agg.columns]
    agg = agg.reset_index().round(4)
    agg.to_csv(os.path.join(OUT, "part2_summary.csv"), index=False)
    with open(os.path.join(OUT, "part2_summary.json"), "w", encoding="utf-8") as f:
        json.dump({"n_urls": len(d), "split_seeds": SPLIT_SEEDS, "attack_budget": BUDGET,
                   "aug_fraction": AUG_FRACTION, "results": agg.to_dict("records")}, f, indent=2)
    plot(agg)
    show = ["model", "accuracy (mean)", "f1 (mean)", "recall (detection rate) (mean)",
            f"detection_under_attack_k{BUDGET} (mean)"]
    print("\nMean over 5 host-disjoint splits:\n" + agg[show].to_string(index=False))
    print(f"Saved to {OUT}")


def plot_tradeoff(tradeoff, rows):
    m = tradeoff.groupby("aug_fraction")[["accuracy", f"detection_under_attack_k{BUDGET}"]].mean() * 100
    o = rows[rows.model == "Original URL features"][["accuracy", f"detection_under_attack_k{BUDGET}"]].mean() * 100
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.plot(m["accuracy"], m[f"detection_under_attack_k{BUDGET}"], "-o", color="#2ca02c", lw=2,
            label="Improved features, varying augmentation")
    for fr, r in m.iterrows():
        ax.annotate(f"{fr:.0%}", (r["accuracy"], r[f"detection_under_attack_k{BUDGET}"]),
                    textcoords="offset points", xytext=(6, 6), fontsize=9,
                    fontweight="bold" if abs(fr - AUG_FRACTION) < 1e-9 else None)
    ax.scatter([o["accuracy"]], [o[f"detection_under_attack_k{BUDGET}"]], s=90, color="#9e9e9e",
               zorder=3, label="Original URL features")
    ax.annotate("Original", (o["accuracy"], o[f"detection_under_attack_k{BUDGET}"]),
                textcoords="offset points", xytext=(8, -4), fontsize=9, color="#616161")
    ax.set_xlabel("Accuracy without attack (%)")
    ax.set_ylabel("Phishing detection under attack (%)")
    ax.set_title("Accuracy vs. robustness trade-off (labels = augmentation fraction)", fontsize=10.5)
    ax.grid(alpha=0.3)
    ax.legend(loc="upper right")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "part2_tradeoff.png"), dpi=200)
    plt.close(fig)


def plot(agg):
    names = ["Original URL features", "Improved features + path-invariance aug. (ours)"]
    labels = ["Original\n(8 URL features)", "Improved\n(ours)"]
    colors = ["#9e9e9e", "#2ca02c"]
    metrics = [("accuracy", "Accuracy\n(no attack)"), ("f1", "F1-score\n(no attack)"),
               (f"detection_under_attack_k{BUDGET}", "Phishing detection\nunder URL-rewriting attack")]
    fig, ax = plt.subplots(figsize=(9, 4.8))
    width = 0.36
    x = np.arange(len(metrics))
    for i, (n, lab, c) in enumerate(zip(names, labels, colors)):
        r = agg[agg.model == n].iloc[0]
        vals = [r[f"{m} (mean)"] * 100 for m, _ in metrics]
        errs = [r[f"{m} (std)"] * 100 for m, _ in metrics]
        bars = ax.bar(x + (i - 0.5) * width, vals, width, yerr=errs, capsize=4, color=c,
                      label=lab.replace("\n", " "))
        for b, v, e in zip(bars, vals, errs):
            ax.text(b.get_x() + b.get_width() / 2, v + e + 1.5, f"{v:.1f}%", ha="center", fontsize=10,
                    fontweight="bold" if i == 1 else None)
    ax.set_xticks(x)
    ax.set_xticklabels([m[1] for m in metrics])
    ax.set_ylim(0, 110)
    ax.set_ylabel("%")
    ax.legend(loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    ax.set_title("Original vs. improved detector (same URLs, same attack; mean of 5 host-disjoint splits)",
                 fontsize=10.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, "part2_comparison.png"), dpi=200)
    plt.close(fig)


if __name__ == "__main__":
    main()
