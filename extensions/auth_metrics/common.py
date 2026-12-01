"""
Shared data loading and model training, matching the main notebook
("Phishing Website Detection_Models & Training.ipynb") step by step:

  np.random.seed(SEED) -> drop 'Domain' -> shuffle with random_state=SEED
  -> 80/20 train_test_split(random_state=12)
  -> Decision Tree, Random Forest, MLP, XGBoost, SVM with the notebook's
     hyper-parameters, trained in the notebook's order.

DT, RF and MLP take no random_state in the notebook, so they draw from
NumPy's global generator. Training them in the same order after
np.random.seed(SEED) gives the same models as the notebook for SEED = 0.
The autoencoder is left out: the notebook reports its reconstruction
accuracy, which is not a classification result.
"""
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA = ROOT / 'DataFiles' / '5.urldata.csv'

# Address-bar features: computable from the URL string alone
# (no DNS / WHOIS / traffic lookup, no page download).
URL_ONLY = ['Have_IP', 'Have_At', 'URL_Length', 'URL_Depth', 'Redirection',
            'https_Domain', 'TinyURL', 'Prefix/Suffix']

# Test accuracy printed in the original notebook (before our changes).
ORIGINAL_TEST_ACC = {
    'Decision Tree': 0.820,
    'Random Forest': 0.824,
    'MLP': 0.858,
    'XGBoost': 0.858,
    'SVM (linear)': 0.806,
}


def load_split(data_path=DEFAULT_DATA, seed=0):
    """Return X_train, X_test, y_train, y_test exactly as the notebook makes them."""
    np.random.seed(seed)
    data0 = pd.read_csv(data_path)
    data = data0.drop(['Domain'], axis=1).copy()
    data = data.sample(frac=1, random_state=seed).reset_index(drop=True)
    y = data['Label']
    X = data.drop('Label', axis=1)
    return train_test_split(X, y, test_size=0.2, random_state=12)


def notebook_models():
    """The five classifiers, in the notebook's training order."""
    return {
        'Decision Tree': DecisionTreeClassifier(max_depth=5),
        'Random Forest': RandomForestClassifier(max_depth=5),
        'MLP': MLPClassifier(alpha=0.001, hidden_layer_sizes=([100, 100, 100])),
        'XGBoost': XGBClassifier(learning_rate=0.4, max_depth=7),
        'SVM (linear)': SVC(kernel='linear', C=1.0, random_state=12),
    }


def url_only_model():
    """Lightweight variant: XGBoost on the 8 URL-string features only."""
    return XGBClassifier(learning_rate=0.4, max_depth=7)


def fit_quietly(model, X, y):
    # The notebook's MLP stops at max_iter=200 before converging; keep its
    # setting so results match, and hide the repeated warning.
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', ConvergenceWarning)
        return model.fit(X, y)


def phishing_score(model, X):
    """Score in [0, 1]; higher = more likely phishing; 0.5 = the model's own cut."""
    if hasattr(model, 'predict_proba'):
        return model.predict_proba(X)[:, 1]
    d = model.decision_function(X)        # SVM: the logistic squash keeps the
    return 1 / (1 + np.exp(-d))           # order and maps the cut (0) to 0.5
