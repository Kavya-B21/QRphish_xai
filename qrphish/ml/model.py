
from typing import Tuple, Dict
import joblib
import numpy as np
from ..features import extract

FEAT_ORDER = ["len_url","num_digits","num_specials","has_ip_host","num_subdomains","tld_len","path_depth","contains_suspicious_word","uses_http","has_at_symbol","has_long_query"]

def vectorize(url: str):
    f = extract(url)
    return np.array([f[k] for k in FEAT_ORDER], dtype=float), f

def predict_with_explain(url: str, model_path: str) -> Tuple[str, Dict]:
    clf = joblib.load(model_path)
    x_vec, fdict = vectorize(url)
    x = x_vec.reshape(1,-1)
    proba = clf.predict_proba(x)[0,1]
    pred = "malicious" if proba >= 0.5 else "benign"
    coef = getattr(clf, "coef_", None)
    if coef is not None:
        contrib = (coef[0] * x_vec)
        idx_sorted = np.argsort(-np.abs(contrib))[:5]
        top = [(FEAT_ORDER[i], float(contrib[i])) for i in idx_sorted]
    else:
        top = []
    return pred, {"proba_malicious": float(proba), "feature_values": fdict, "top_contributors": top}
