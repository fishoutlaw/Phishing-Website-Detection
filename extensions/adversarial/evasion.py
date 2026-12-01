"""
Greedy black-box evasion attack on a trained phishing classifier.

Attacker knowledge: query access only (can submit a feature vector and read the model's
phishing probability), like probing a deployed detection API. No access to model internals.

For each phishing sample the attack repeats up to `budget` times:
    try every allowed (feature, value) change on the attackable features,
    keep the single change that lowers P(phishing) the most.
It stops early for a sample once the model labels it legitimate (P(phishing) < 0.5).
"""

import numpy as np
import pandas as pd

from threat_model import FEATURE_VALUES


def greedy_evasion(model, X_phish: pd.DataFrame, attackable, budget: int):
    """
    Returns
        X_adv     : DataFrame of modified samples (after at most `budget` changes)
        n_changes : array, number of features changed per sample (budget+1 = never evaded)
        changed   : list of lists, which features were changed for each sample
    """
    X = X_phish.to_numpy(dtype=float).copy()
    cols = list(X_phish.columns)
    n = len(X)
    candidates = [(cols.index(f), v) for f in attackable for v in FEATURE_VALUES[f]]

    proba = model.predict_proba(X)[:, 1]
    evaded = proba < 0.5
    n_changes = np.where(evaded, 0, budget + 1)
    used = np.zeros((n, len(cols)), dtype=bool)   # each feature is changed at most once
    changed = [[] for _ in range(n)]

    for step in range(1, budget + 1):
        active = np.where(~evaded)[0]
        if len(active) == 0:
            break
        best_p = proba[active].copy()
        best_cand = np.full(len(active), -1)
        for ci, (j, v) in enumerate(candidates):
            Xc = X[active].copy()
            Xc[:, j] = v
            p = model.predict_proba(Xc)[:, 1]
            ok = (~used[active, j]) & (X[active, j] != v) & (p < best_p - 1e-9)
            best_p[ok] = p[ok]
            best_cand[ok] = ci
        for k, i in enumerate(active):
            ci = best_cand[k]
            if ci < 0:
                continue                      # no change helps this sample any more
            j, v = candidates[ci]
            X[i, j] = v
            used[i, j] = True
            changed[i].append(cols[j])
            proba[i] = best_p[k]
            if proba[i] < 0.5:
                evaded[i] = True
                n_changes[i] = step

    return pd.DataFrame(X, columns=cols), n_changes, changed


def detection_curve(n_changes, budget: int):
    """Detection rate on phishing samples when the attacker may change at most k features."""
    return [float(np.mean(n_changes > k)) for k in range(budget + 1)]
