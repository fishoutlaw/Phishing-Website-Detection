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
  python extensions/auth_metrics/ext2_scores.py      # optional, adds extension 2
  python extensions/auth_metrics/auth_metrics.py
Outputs in extensions/auth_metrics/results/:
  metrics.csv          one row per model
  scores_test.csv      phishing score of every test URL, per model
  far_frr_curves.png   FAR / FRR vs threshold with the EER point
  dashboard.html       threshold dashboard (open in any browser, no server)
If extensions/adversarial/ (extension 2) is present, its threat model is used
to attack every model: up to 3 URL-string / page-HTML feature values of each
phishing test sample are changed to lower P(phishing) (FAR_attacked,
EER_attacked in metrics.csv, a dashed line in far_frr_curves.png).
If results/ext2_scores.csv exists (made by ext2_scores.py), extension 2's
detectors are added to the dashboard with a before / after attack toggle, and
  ext2_metrics.csv           their metrics, before and after the attack
  ext2_far_frr_curves.png    their FAR / FRR curves, before and after the attack
"""
import argparse
import json
import sys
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
ADV = HERE.parent / 'adversarial'      # extension 2, for its threat model
ATTACK_BUDGET = 3


def load_threat_model():
    """Extension 2's threat model (which features a phisher can change), if present."""
    sys.path.insert(0, str(ADV))
    try:
        import threat_model
    except ImportError:
        return None
    return threat_model


def feature_attack(model, X_phish, attackable, values, budget=ATTACK_BUDGET):
    """Extension 2's greedy black-box attack on feature values, spending the whole budget.

    Each step tries every allowed (feature, value) change and keeps the one that
    lowers P(phishing) the most; each feature changes at most once. Extension 2's
    version stops as soon as P(phishing) < 0.5; this one keeps going so that a
    lower threshold is not mistaken for a defence. At t = 0.5 both catch the
    same samples. Returns the phishing scores after the attack.
    """
    cols = list(X_phish.columns)
    X = X_phish.to_numpy(dtype=float).copy()
    cand = [(cols.index(f), v) for f in attackable if f in cols for v in values[f]]

    def score(A):
        return phishing_score(model, pd.DataFrame(A, columns=cols))

    proba = score(X)
    used = np.zeros(X.shape, dtype=bool)
    for _ in range(budget):
        best_p, best_c = proba.copy(), np.full(len(X), -1)
        for ci, (j, v) in enumerate(cand):
            Xc = X.copy()
            Xc[:, j] = v
            p = score(Xc)
            ok = (~used[:, j]) & (X[:, j] != v) & (p < best_p - 1e-9)
            best_p[ok], best_c[ok] = p[ok], ci
        for i in np.where(best_c >= 0)[0]:
            j, v = cand[best_c[i]]
            X[i, j], used[i, j], proba[i] = v, True, best_p[i]
    return proba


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


def metric_row(y_phish, pred, score):
    """Authentication and detection metrics at the given decisions + presets."""
    ta, tr, fa, fr = auth_counts(y_phish, pred)
    row = {
        'accuracy': accuracy_score(y_phish, pred),
        'precision_phish': precision_score(y_phish, pred),
        'recall_phish': recall_score(y_phish, pred),
        'f1_phish': f1_score(y_phish, pred),
        'precision_legit': precision_score(y_phish, pred, pos_label=0),
        'recall_legit': recall_score(y_phish, pred, pos_label=0),
        'f1_legit': f1_score(y_phish, pred, pos_label=0),
        'TA': ta, 'TR': tr, 'FA': fa, 'FR': fr,
        'FAR': fa / (fa + tr),
        'FRR': fr / (fr + ta),
        'EER': auth_eer(1 - y_phish, 1 - score),
        'AUC': roc_auc_score(y_phish, score),
    }
    row.update(operating_points(y_phish, score))
    return row


def evaluate(name, model, Xtr, Xte, ytr, yte, feats, tm=None):
    fit_quietly(model, Xtr[feats], ytr)
    t0 = time.perf_counter()
    pred = model.predict(Xte[feats])
    us_per_url = (time.perf_counter() - t0) / len(Xte) * 1e6
    score = phishing_score(model, Xte[feats])
    row = {'model': name, 'features': len(feats), **metric_row(yte, pred, score),
           'inference_us_per_url': us_per_url}
    attacked = None
    if tm is not None:
        attackable = tm.SCENARIOS['URL + HTML (Tier 1+2)']
        attacked = score.copy()
        attacked[yte == 1] = feature_attack(model, Xte[feats][yte == 1], attackable,
                                            tm.FEATURE_VALUES)
        att = metric_row(yte, (attacked >= 0.5).astype(int), attacked)
        row['FAR_attacked'], row['EER_attacked'] = att['FAR'], att['EER']
    return row, score, attacked


def load_ext2(*dirs):
    """Extension 2 scores from ext2_scores.py, or None if it has not been run.

    The attacked score replaces the clean one for phishing URLs only:
    the attacker rewrites phishing URLs, legitimate URLs stay as they are.
    """
    for d in dirs:
        f = Path(d) / 'ext2_scores.csv'
        if f.exists():
            break
    else:
        return None
    info = json.loads((f.parent / 'ext2_info.json').read_text(encoding='utf-8'))
    df = pd.read_csv(f)
    y = df.pop('label_phishing').to_numpy()
    names = [c for c in df.columns if not c.endswith(' (attacked)')]
    rows, clean, attacked = [], {}, {}
    for n in names:
        c = df[n].to_numpy()
        a = np.where(y == 1, df[n + ' (attacked)'].to_numpy(), c)
        clean[n], attacked[n] = c, a
        row = {'model': n, 'features': info['features'][n],
               **metric_row(y, (c >= 0.5).astype(int), c),
               'inference_us_per_url': info['inference_us_per_url'][n]}
        att = metric_row(y, (a >= 0.5).astype(int), a)
        for k in ['accuracy', 'FAR', 'EER', 'AUC', 'eer_threshold', 'eer_far', 'eer_frr',
                  'far5_threshold', 'far5_frr', 'frr1_threshold', 'frr1_far']:
            row[k + '_attacked'] = att[k]
        rows.append(row)
    return {'y': y, 'clean': clean, 'attacked': attacked, 'info': info,
            'metrics': pd.DataFrame(rows).set_index('model')}


def plot_curves(scores, yte, metrics, out_png, attacked=None):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    names = list(scores)
    cols = 3
    rows = int(np.ceil(len(names) / cols))
    fig, axes = plt.subplots(rows, cols, figsize=(4.2 * cols, 3.6 * rows + 0.5), sharey=True)
    axes = np.atleast_1d(axes).ravel()
    ts = np.linspace(0, 1, 501)
    for ax, name in zip(axes, names):
        s = scores[name]
        far = np.array([np.mean(s[yte == 1] < t) for t in ts])    # phishing allowed
        frr = np.array([np.mean(s[yte == 0] >= t) for t in ts])   # legit blocked
        ax.plot(ts, far, color='#f47230', lw=2, label='FAR (phishing allowed)')
        if attacked:
            a = attacked[name]
            far_a = np.array([np.mean(a[yte == 1] < t) for t in ts])
            ax.plot(ts, far_a, color='#f47230', lw=1.6, ls='--', label='FAR after attack')
        ax.plot(ts, frr, color='#257de0', lw=2, label='FRR (legit blocked)')
        eer = metrics.loc[name, 'EER']
        t_eer = metrics.loc[name, 'eer_threshold']
        ax.scatter([t_eer], [eer], color='#15202b', zorder=5, s=36, label='EER')
        ax.set_title(f'{name} (EER {eer:.1%})', fontsize=11)
        ax.set_xlabel('Block threshold t (block if score >= t)')
        ax.set_xlim(0, 1)
        ax.grid(alpha=0.25)
    for ax in axes[len(names):]:
        ax.axis('off')
    for ax in axes[::cols]:
        ax.set_ylabel('Error rate')
    fig.legend(*axes[0].get_legend_handles_labels(), loc='lower center', ncol=4, fontsize=9,
               frameon=False)
    fig.suptitle('FAR / FRR vs threshold, test set', fontsize=12)
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_attack_curves(ext2, out_png):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    y, m = ext2['y'], ext2['metrics']
    names = list(ext2['clean'])
    fig, axes = plt.subplots(1, len(names), figsize=(4.2 * len(names), 4.0), sharey=True)
    ts = np.linspace(0, 1, 501)
    for ax, name in zip(np.atleast_1d(axes), names):
        c, a = ext2['clean'][name], ext2['attacked'][name]
        frr = np.array([np.mean(c[y == 0] >= t) for t in ts])
        far = np.array([np.mean(c[y == 1] < t) for t in ts])
        far_a = np.array([np.mean(a[y == 1] < t) for t in ts])
        ax.plot(ts, far, color='#f47230', lw=2, label='FAR, no attack')
        ax.plot(ts, far_a, color='#f47230', lw=2, ls='--', label='FAR, after attack')
        ax.plot(ts, frr, color='#257de0', lw=2, label='FRR')
        ax.scatter([m.loc[name, 'eer_threshold']], [m.loc[name, 'EER']], color='#15202b',
                   zorder=5, s=30, label='EER, no attack')
        ax.scatter([m.loc[name, 'eer_threshold_attacked']], [m.loc[name, 'EER_attacked']],
                   color='#15202b', marker='s', zorder=5, s=30, label='EER, after attack')
        ax.set_title(f"{name}\nEER {m.loc[name, 'EER']:.1%} -> {m.loc[name, 'EER_attacked']:.1%} "
                     'after attack', fontsize=10.5)
        ax.set_xlabel('Block threshold t (block if score >= t)')
        ax.set_xlim(0, 1)
        ax.grid(alpha=0.25)
    first = np.atleast_1d(axes)[0]
    first.set_ylabel('Error rate')
    fig.legend(*first.get_legend_handles_labels(), loc='lower center', ncol=5, fontsize=9,
               frameon=False)
    fig.suptitle('Extension 2 detectors: FAR / FRR vs threshold, before and after the URL attack '
                 f"(host split {ext2['info']['split_seed']})", fontsize=11)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def r6(v):
    return round(float(v), 6)


def model_entry(name, row, set_key, score):
    return {
        'name': name,
        'set': set_key,
        'scores': [round(float(v), 5) for v in score],
        'eer': r6(row['EER']),
        'auc': r6(row['AUC']),
        'acc': r6(row['accuracy']),
        'f1': r6(row['f1_phish']),
        'far': r6(row['FAR']),
        'frr': r6(row['FRR']),
        'features': int(row['features']),
    }


def dashboard_body(metrics, scores, yte, info, ext2=None, attacked=None):
    template = (HERE / 'dashboard_template.html').read_text(encoding='utf-8')
    sets = {'main': {'title': '확장안 1 · 원본 특징 데이터',
                     'labels': yte.astype(int).tolist(), 'info': info}}
    models = [model_entry(n, metrics.loc[n], 'main', scores[n]) for n in scores]
    if attacked:
        for e in models:
            n = e['name']
            e['attacked'] = [round(float(v), 5) for v in attacked[n]]
            e['eer_attack'] = r6(metrics.loc[n, 'EER_attacked'])
            e['far_attack'] = r6(metrics.loc[n, 'FAR_attacked'])
    if ext2 is not None:
        sets['ext2'] = {'title': '확장안 2 · URL 문자열 데이터',
                        'labels': ext2['y'].astype(int).tolist(), 'info': ext2['info']}
        for n in ext2['clean']:
            row = ext2['metrics'].loc[n]
            e = model_entry(n, row, 'ext2', ext2['clean'][n])
            e['attacked'] = [round(float(v), 5) for v in ext2['attacked'][n]]
            e['eer_attack'] = r6(row['EER_attacked'])
            e['far_attack'] = r6(row['FAR_attacked'])
            models.append(e)
    payload = {'sets': sets, 'models': models}
    marker = '/*__DATA__*/null'
    assert marker in template, 'data marker missing from dashboard_template.html'
    return template.replace(marker, json.dumps(payload, ensure_ascii=False, separators=(',', ':')))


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

    tm = load_threat_model()
    if tm is not None:
        info['attack'] = {'budget': ATTACK_BUDGET,
                          'features': len(tm.SCENARIOS['URL + HTML (Tier 1+2)'])}
    feats = list(Xtr.columns)
    rows, scores, attacked = [], {}, {}
    todo = [(n, m, feats) for n, m in notebook_models().items()]
    todo.append(('XGBoost (URL only)', url_only_model(), URL_ONLY))
    for name, model, fs in todo:
        row, s, a = evaluate(name, model, Xtr, Xte, ytr, yte, fs, tm)
        rows.append(row)
        scores[name] = s
        if a is not None:
            attacked[name] = a

    metrics = pd.DataFrame(rows).set_index('model')
    metrics.to_csv(out / 'metrics.csv', float_format='%.4f')
    cols = {'label_phishing': yte, **scores}
    for n, a in attacked.items():
        cols[n + ' (attacked)'] = np.where(yte == 1, a, np.nan)
    pd.DataFrame(cols).to_csv(out / 'scores_test.csv', index=False, float_format='%.5f')
    plot_curves(scores, yte, metrics, out / 'far_frr_curves.png', attacked)
    ext2 = load_ext2(out, HERE / 'results')
    if ext2 is not None:
        ext2['metrics'].to_csv(out / 'ext2_metrics.csv', float_format='%.4f')
        plot_attack_curves(ext2, out / 'ext2_far_frr_curves.png')
    write_dashboard(dashboard_body(metrics, scores, yte, info, ext2, attacked),
                    out / 'dashboard.html')

    pd.set_option('display.width', 200)
    pct = ['accuracy', 'f1_phish', 'f1_legit', 'FAR', 'FRR', 'EER']
    show = metrics[pct].mul(100).round(1)
    show['AUC'] = metrics['AUC'].round(3)
    show['us/URL'] = metrics['inference_us_per_url'].round(1)
    if attacked:
        show['FAR_attacked'] = metrics['FAR_attacked'].mul(100).round(1)
        show['EER_attacked'] = metrics['EER_attacked'].mul(100).round(1)
    print('Authentication metrics at the default threshold 0.5 (percent; attacked = '
          f'up to {ATTACK_BUDGET} URL/HTML feature values changed):')
    print(show.to_string())
    print('\nOperating points:')
    op = metrics[['eer_threshold', 'eer_far', 'eer_frr', 'far5_threshold', 'far5_frr',
                  'frr1_threshold', 'frr1_far']].round(3)
    print(op.to_string())
    print('\nData facts:', json.dumps(info))
    if ext2 is None:
        print('\nExtension 2 scores not found (run ext2_scores.py to add them).')
    else:
        em = ext2['metrics']
        show2 = em[['accuracy', 'FAR', 'FRR', 'EER', 'FAR_attacked', 'EER_attacked']].mul(100).round(1)
        print(f"\nExtension 2 detectors, host split {ext2['info']['split_seed']}, "
              'threshold 0.5 (percent; attacked = phishing URLs rewritten up to 3 times):')
        print(show2.to_string())
        print(f'Wrote {out}/ext2_metrics.csv, ext2_far_frr_curves.png')
    print(f'\nWrote {out}/metrics.csv, scores_test.csv, far_frr_curves.png, dashboard.html')


if __name__ == '__main__':
    main()
