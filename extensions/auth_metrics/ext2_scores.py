"""
Optional step: phishing scores of extension 2's detectors, before and after
the URL-rewriting attack, for the threshold dashboard.

Extension 2 (extensions/adversarial/) is used as is: this script imports its
data loader, detectors and URL rewrites without changing any of its files.
It trains the three detectors on the first host-disjoint split (seed 12) and
scores the test URLs.

Attack used here: the same greedy rewriting with the same budget (3), but it
keeps lowering P(phishing) until the budget is spent instead of stopping as
soon as the score drops below 0.5. Extension 2's attack is tuned to the 0.5
threshold, so with it any lower threshold would look like a free defence.
At t = 0.5 both versions catch exactly the same URLs (same greedy path).

Usage (from the repository root):
  python extensions/auth_metrics/ext2_scores.py      # about 1-2 minutes
  python extensions/auth_metrics/auth_metrics.py     # picks the scores up

Outputs in extensions/auth_metrics/results/:
  ext2_scores.csv    one row per test URL: label + clean / attacked score per detector
  ext2_info.json     split facts
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

HERE = Path(__file__).resolve().parent
ADV = HERE.parent / 'adversarial'
sys.path.insert(0, str(ADV))
import part2_improved_detector as p2   # noqa: E402  (extension 2, unmodified)
from url_attack import rewrites        # noqa: E402

SPLIT_SEED = p2.SPLIT_SEEDS[0]
NAMES = {   # extension 2 name -> short dashboard name
    'Original URL features': 'Original URL features',
    'Improved features (no augmentation)': 'Improved features',
    'Improved features + path-invariance aug. (ours)': 'Improved + augmentation',
}
N_FEATURES = {'Original URL features': 8, 'Improved features': 23, 'Improved + augmentation': 23}


def min_score_attack(score_fn, urls, legit_tails, budget):
    """Greedy rewriting that spends the whole budget minimising P(phishing)."""
    cur = list(urls)
    proba = score_fn(cur)
    for _ in range(budget):
        cands, owner = [], []
        for i, u in enumerate(cur):
            r = rewrites(u, legit_tails)
            cands += r
            owner += [i] * len(r)
        p = score_fn(cands)
        owner = np.array(owner)
        best = pd.Series(p).groupby(owner).idxmin()
        for i, j in best.items():
            if p[j] < proba[i]:
                cur[i], proba[i] = cands[j], p[j]
    return proba


def main():
    d = p2.load_urls()
    tr, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=SPLIT_SEED)
                  .split(d, groups=d.host))
    dtr, dte = d.loc[tr], d.loc[te]
    train_pool = dtr[dtr.label == 0].url.map(p2.tail).unique()
    attack_tails = (dte[dte.label == 0].url.map(p2.tail).drop_duplicates()
                    .sample(30, random_state=SPLIT_SEED).tolist())
    test_urls = dte.url.tolist()
    is_phish = (dte.label == 1).to_numpy()
    phish_urls = [u for u, f in zip(test_urls, is_phish) if f]

    out = pd.DataFrame({'label_phishing': dte.label.to_numpy()})
    timing = {}
    for long_name, make in p2.DETECTORS.items():
        name = NAMES[long_name]
        t0 = time.time()
        det = make().fit(dtr.url, dtr.label, train_pool, SPLIT_SEED)
        clean = det.score(test_urls)
        X = det.feats(test_urls)
        t1 = time.perf_counter()
        for _ in range(5):
            det.model.predict_proba(X)
        timing[name] = (time.perf_counter() - t1) / 5 / len(X) * 1e6
        attacked = np.full(len(test_urls), np.nan)
        attacked[is_phish] = min_score_attack(det.score, phish_urls, attack_tails, p2.BUDGET)
        out[name] = clean
        out[name + ' (attacked)'] = attacked
        caught = np.mean(attacked[is_phish] >= 0.5)
        print(f'{name}: detection {np.mean(clean[is_phish] >= 0.5):.3f} -> '
              f'{caught:.3f} under attack (t = 0.5), {time.time() - t0:.0f} s')

    res = HERE / 'results'
    res.mkdir(exist_ok=True)
    out.to_csv(res / 'ext2_scores.csv', index=False, float_format='%.5f')
    info = {
        'split_seed': SPLIT_SEED,
        'attack_budget': p2.BUDGET,
        'train_rows': int(len(dtr)),
        'test_rows': int(len(dte)),
        'test_legit': int((~is_phish).sum()),
        'test_phish': int(is_phish.sum()),
        'test_hosts': int(dte.host.nunique()),
        'features': N_FEATURES,
        'inference_us_per_url': {k: round(v, 2) for k, v in timing.items()},
    }
    (res / 'ext2_info.json').write_text(json.dumps(info, ensure_ascii=False, indent=2),
                                        encoding='utf-8')
    print(f'Wrote {res}/ext2_scores.csv, ext2_info.json')


if __name__ == '__main__':
    main()
