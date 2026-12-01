"""
Step 1: reproduce the notebook's results over several seeds.

For each seed the data is shuffled and the models are trained exactly as in
the notebook (see common.py). Seed 0 gives the notebook's own numbers.
Besides accuracy it records Precision, Recall, F1 (phishing = positive) and
ROC AUC, then reports mean and standard deviation over the seeds next to the
test accuracy printed in the original notebook.

Usage (from the repository root):
  python extensions/auth_metrics/reproduce.py              # seeds 0-4
  python extensions/auth_metrics/reproduce.py --seeds 0 1 2

Outputs in extensions/auth_metrics/results/:
  reproduction_by_seed.csv   one row per (seed, model)
  reproduction_summary.csv   mean / std per model + original accuracy
  roc_curves.png             ROC curves of the five models (first seed)
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)

from common import (DEFAULT_DATA, ORIGINAL_TEST_ACC, fit_quietly, load_split,
                    notebook_models, phishing_score)

HERE = Path(__file__).resolve().parent


def run_seed(data_path, seed):
    Xtr, Xte, ytr, yte = load_split(data_path, seed)
    rows, rocs = [], {}
    for name, model in notebook_models().items():
        fit_quietly(model, Xtr, ytr)
        pred = model.predict(Xte)
        score = phishing_score(model, Xte)
        rows.append({
            'seed': seed,
            'model': name,
            'train_accuracy': accuracy_score(ytr, model.predict(Xtr)),
            'test_accuracy': accuracy_score(yte, pred),
            'precision': precision_score(yte, pred),
            'recall': recall_score(yte, pred),
            'f1': f1_score(yte, pred),
            'auc': roc_auc_score(yte, score),
        })
        fpr, tpr, _ = roc_curve(yte, score)
        rocs[name] = (fpr, tpr, rows[-1]['auc'])
    return rows, rocs


def plot_roc(rocs, seed, out_png):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(6, 5.4))
    for name, (fpr, tpr, auc) in rocs.items():
        ax.plot(fpr, tpr, lw=2, label=f'{name} (AUC {auc:.3f})')
    ax.plot([0, 1], [0, 1], color='#999999', lw=1, ls='--')
    ax.set_xlabel('False positive rate (legitimate sites flagged)')
    ax.set_ylabel('True positive rate (phishing sites caught)')
    ax.set_title(f'ROC curves, test set (seed {seed})')
    ax.grid(alpha=0.25)
    ax.legend(loc='lower right', fontsize=9)
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default=str(DEFAULT_DATA))
    ap.add_argument('--out', default=str(HERE / 'results'))
    ap.add_argument('--seeds', type=int, nargs='+', default=[0, 1, 2, 3, 4])
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    all_rows = []
    for i, seed in enumerate(args.seeds):
        rows, rocs = run_seed(args.data, seed)
        all_rows += rows
        if i == 0:
            plot_roc(rocs, seed, out / 'roc_curves.png')
        print(f'seed {seed}: ' + ', '.join(
            f"{r['model']} {r['test_accuracy']:.3f}" for r in rows))

    by_seed = pd.DataFrame(all_rows)
    by_seed.to_csv(out / 'reproduction_by_seed.csv', index=False, float_format='%.4f')

    metrics = ['train_accuracy', 'test_accuracy', 'precision', 'recall', 'f1', 'auc']
    order = list(notebook_models())
    g = by_seed.groupby('model')[metrics]
    summary = g.mean().add_suffix('_mean').join(g.std(ddof=0).add_suffix('_std'))
    summary = summary.loc[order]
    summary.insert(0, 'original_test_accuracy', [ORIGINAL_TEST_ACC[m] for m in order])
    summary['difference_vs_original'] = (summary['test_accuracy_mean']
                                         - summary['original_test_accuracy'])
    summary.to_csv(out / 'reproduction_summary.csv', float_format='%.4f')

    def pm(m):
        return summary[f'{m}_mean'].map('{:.3f}'.format) + ' ± ' + \
            summary[f'{m}_std'].map('{:.3f}'.format)
    table = pd.DataFrame({
        'original test acc': summary['original_test_accuracy'].map('{:.3f}'.format),
        'test acc': pm('test_accuracy'),
        'precision': pm('precision'),
        'recall': pm('recall'),
        'F1': pm('f1'),
        'AUC': pm('auc'),
        'diff (pp)': (summary['difference_vs_original'] * 100).map('{:+.1f}'.format),
    })
    print()
    print(f'Mean ± std over seeds {args.seeds} (phishing = positive class)')
    print(table.to_string())
    print(f'\nWrote {out}/reproduction_by_seed.csv, reproduction_summary.csv, roc_curves.png')


if __name__ == '__main__':
    main()
