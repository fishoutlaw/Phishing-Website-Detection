"""
Step 2 (extension): evaluate the phishing models with user-authentication
metrics (FAR, FRR, EER) and build the threshold dashboard.

Mapping (authentication -> phishing):
  legitimate user  -> legitimate website   (should be ACCEPTED / allowed)
  impostor         -> phishing website     (should be REJECTED / blocked)
  TA  legit site allowed        TR  phishing site blocked
  FA  phishing site allowed     FR  legit site blocked
  FAR = FA / (FA + TR)  -> security  (share of phishing that gets through)
  FRR = FR / (FR + TA)  -> usability (share of legit sites that get blocked)
  EER = the point where FAR == FRR as the decision threshold is varied

Precision / Recall / F1 are reported both ways:
  *_phish : positive = phishing (usual in phishing-detection papers)
  *_legit : positive = legitimate / "accepted" (authentication view)

Usage (from the repository root):
  python extensions/auth_metrics/auth_metrics.py
Outputs in extensions/auth_metrics/results/:
  metrics.csv          one row per model
  scores_test.csv      phishing score of every test URL, per model
  far_frr_curves.png   FAR / FRR vs threshold with the EER point
  dashboard.html       threshold dashboard (open in any browser, no server)
"""
import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.interpolate import interp1d
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)

from common import (DEFAULT_DATA, URL_ONLY, fit_quietly, load_split,
                    notebook_models, phishing_score, url_only_model)

HERE = Path(__file__).resolve().parent


def auth_eer(y_true_legit, legit_score):
    """EER from the ROC curve with linear interpolation (roc_curve + interp1d).

    Positive class = legitimate site, so the ROC false-positive rate is the
    share of phishing sites accepted (FAR) and 1 - TPR is the share of
    legitimate sites rejected (FRR).
    """
    fpr, tpr, thresholds = roc_curve(y_true_legit, legit_score)
    frr = 1 - tpr
    f = interp1d(fpr - frr, fpr)          # FAR where FAR - FRR = 0
    return float(f(0))


def auth_counts(y_phish, pred_phish):
    """TA / TR / FA / FR in authentication terms (pred_phish = 1 means 'blocked')."""
    ta = int(np.sum((y_phish == 0) & (pred_phish == 0)))
    fr = int(np.sum((y_phish == 0) & (pred_phish == 1)))
    fa = int(np.sum((y_phish == 1) & (pred_phish == 0)))
    tr = int(np.sum((y_phish == 1) & (pred_phish == 1)))
    return ta, tr, fa, fr


def operating_points(y_phish, score):
    """Thresholds the dashboard presets use, computed the same way here."""
    cand = np.append(np.unique(score), 1.00001)
    far = np.array([np.mean(score[y_phish == 1] < c) for c in cand])
    frr = np.array([np.mean(score[y_phish == 0] >= c) for c in cand])
    i_eer = int(np.argmin(np.abs(far - frr)))
    sec = np.where(far <= 0.05)[0]
    use = np.where(frr <= 0.01)[0]
    i_sec, i_use = int(sec.max()), int(use.min())
    return {
        'eer_threshold': cand[i_eer], 'eer_far': far[i_eer], 'eer_frr': frr[i_eer],
        'far5_threshold': cand[i_sec], 'far5_frr': frr[i_sec],
        'frr1_threshold': cand[i_use], 'frr1_far': far[i_use],
    }


def evaluate(name, model, Xtr, Xte, ytr, yte, feats):
    fit_quietly(model, Xtr[feats], ytr)
    t0 = time.perf_counter()
    pred = model.predict(Xte[feats])
    us_per_url = (time.perf_counter() - t0) / len(Xte) * 1e6
    score = phishing_score(model, Xte[feats])

    ta, tr, fa, fr = auth_counts(yte, pred)
    row = {
        'model': name,
        'features': len(feats),
        'accuracy': accuracy_score(yte, pred),
        'precision_phish': precision_score(yte, pred),
        'recall_phish': recall_score(yte, pred),
        'f1_phish': f1_score(yte, pred),
        'precision_legit': precision_score(yte, pred, pos_label=0),
        'recall_legit': recall_score(yte, pred, pos_label=0),
        'f1_legit': f1_score(yte, pred, pos_label=0),
        'TA': ta, 'TR': tr, 'FA': fa, 'FR': fr,
        'FAR': fa / (fa + tr),
        'FRR': fr / (fr + ta),
        'EER': auth_eer(1 - yte, 1 - score),
        'AUC': roc_auc_score(yte, score),
        'inference_us_per_url': us_per_url,
    }
    row.update(operating_points(yte, score))
    return row, score


def plot_curves(scores, yte, metrics, out_png):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    names = list(scores)
    cols = 3
    rows = int(np.ceil(len(names) / cols))
    fig, axes = plt.subplots(rows, cols, figsize=(4.2 * cols, 3.5 * rows), sharey=True)
    axes = np.atleast_1d(axes).ravel()
    ts = np.linspace(0, 1, 501)
    for ax, name in zip(axes, names):
        s = scores[name]
        far = np.array([np.mean(s[yte == 1] < t) for t in ts])    # phishing allowed
        frr = np.array([np.mean(s[yte == 0] >= t) for t in ts])   # legit blocked
        ax.plot(ts, far, color='#f47230', lw=2, label='FAR (phishing allowed)')
        ax.plot(ts, frr, color='#257de0', lw=2, label='FRR (legit blocked)')
        eer = metrics.loc[name, 'EER']
        t_eer = metrics.loc[name, 'eer_threshold']
        ax.scatter([t_eer], [eer], color='#15202b', zorder=5, s=36, label=f'EER = {eer:.1%}')
        ax.set_title(name, fontsize=11)
        ax.set_xlabel('Block threshold t (block if score >= t)')
        ax.set_xlim(0, 1)
        ax.grid(alpha=0.25)
        ax.legend(fontsize=8, loc='upper center')
    for ax in axes[len(names):]:
        ax.axis('off')
    for ax in axes[::cols]:
        ax.set_ylabel('Error rate')
    fig.suptitle('FAR / FRR vs threshold, test set', fontsize=12)
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def dashboard_body(metrics, scores, yte, info):
    template = (HERE / 'dashboard_template.html').read_text(encoding='utf-8')
    payload = {
        'info': info,
        'labels': yte.astype(int).tolist(),
        'models': [
            {
                'name': name,
                'scores': [round(float(v), 5) for v in scores[name]],
                'eer': round(float(metrics.loc[name, 'EER']), 6),
                'auc': round(float(metrics.loc[name, 'AUC']), 6),
                'acc': round(float(metrics.loc[name, 'accuracy']), 6),
                'f1': round(float(metrics.loc[name, 'f1_phish']), 6),
                'far': round(float(metrics.loc[name, 'FAR']), 6),
                'frr': round(float(metrics.loc[name, 'FRR']), 6),
                'us': round(float(metrics.loc[name, 'inference_us_per_url']), 2),
                'features': int(metrics.loc[name, 'features']),
            }
            for name in scores
        ],
    }
    marker = '/*__DATA__*/null'
    assert marker in template, 'data marker missing from dashboard_template.html'
    return template.replace(marker, json.dumps(payload, separators=(',', ':')))


def write_dashboard(body, out_html):
    page = ('<!doctype html>\n<html lang="ko">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1, '
            'viewport-fit=cover">\n</head>\n<body>\n' + body + '\n</body>\n</html>\n')
    out_html.write_text(page, encoding='utf-8')


def data_facts(data_path, Xtr, Xte, yte):
    df = pd.read_csv(data_path).drop(columns=['Domain'])
    feats = [c for c in df.columns if c != 'Label']
    g = df.groupby(feats)['Label'].agg(['mean', 'count'])
    mixed = g[(g['mean'] > 0) & (g['mean'] < 1)]
    ceiling = (g['count'] * np.maximum(g['mean'], 1 - g['mean'])).sum() / len(df)
    seen = set(map(tuple, Xtr.values))
    overlap = float(np.mean([tuple(r) in seen for r in Xte.values]))
    return {
        'rows': int(len(df)),
        'distinct_rows': int(df[feats].drop_duplicates().shape[0]),
        'mixed_vectors': int(len(mixed)),
        'mixed_rows': int(mixed['count'].sum()),
        'accuracy_ceiling': round(float(ceiling), 4),
        'test_rows': int(len(yte)),
        'test_legit': int(np.sum(yte == 0)),
        'test_phish': int(np.sum(yte == 1)),
        'test_overlap_with_train': round(overlap, 4),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default=str(DEFAULT_DATA))
    ap.add_argument('--out', default=str(HERE / 'results'))
    ap.add_argument('--seed', type=int, default=0,
                    help='shuffle seed; 0 matches the notebook')
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    Xtr, Xte, ytr, yte = load_split(args.data, args.seed)
    ytr, yte = ytr.values, yte.values
    info = data_facts(args.data, Xtr, Xte, yte)
    info['seed'] = args.seed

    feats = list(Xtr.columns)
    rows, scores = [], {}
    for name, model in notebook_models().items():
        row, s = evaluate(name, model, Xtr, Xte, ytr, yte, feats)
        rows.append(row)
        scores[name] = s
    row, s = evaluate('XGBoost (URL only)', url_only_model(), Xtr, Xte, ytr, yte, URL_ONLY)
    rows.append(row)
    scores['XGBoost (URL only)'] = s

    metrics = pd.DataFrame(rows).set_index('model')
    metrics.to_csv(out / 'metrics.csv', float_format='%.4f')
    pd.DataFrame({'label_phishing': yte, **scores}).to_csv(
        out / 'scores_test.csv', index=False, float_format='%.5f')
    plot_curves(scores, yte, metrics, out / 'far_frr_curves.png')
    write_dashboard(dashboard_body(metrics, scores, yte, info), out / 'dashboard.html')

    pd.set_option('display.width', 200)
    pct = ['accuracy', 'f1_phish', 'f1_legit', 'FAR', 'FRR', 'EER']
    show = metrics[pct].mul(100).round(1)
    show['AUC'] = metrics['AUC'].round(3)
    show['us/URL'] = metrics['inference_us_per_url'].round(1)
    print('Authentication metrics at the default threshold 0.5 (percent):')
    print(show.to_string())
    print('\nOperating points:')
    op = metrics[['eer_threshold', 'eer_far', 'eer_frr', 'far5_threshold', 'far5_frr',
                  'frr1_threshold', 'frr1_far']].round(3)
    print(op.to_string())
    print('\nData facts:', json.dumps(info))
    print(f'\nWrote {out}/metrics.csv, scores_test.csv, far_frr_curves.png, dashboard.html')


if __name__ == '__main__':
    main()
