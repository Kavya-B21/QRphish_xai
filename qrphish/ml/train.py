import csv, argparse, joblib, os
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from qrphish.features import extract
import numpy as np
FEAT_ORDER = ["len_url","num_digits","num_specials","has_ip_host","num_subdomains",
            "tld_len","path_depth","contains_suspicious_word","uses_http","has_at_symbol","has_long_query"]

def load_data(csv_path):
    X, y = [], []
    with open(csv_path, newline='', encoding='utf-8') as f:
        r = csv.DictReader(f)
        for row in r:
            url = row["url"]
            label = 1 if row["label"].strip().lower() in ("1","malicious","phishing","malware","bad") else 0
            feats = extract(url)
            X.append([feats[k] for k in FEAT_ORDER])
            y.append(label)
    return np.array(X, dtype=float), np.array(y, dtype=int)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="CSV with columns: label,url (label: 1 malicious, 0 benign)")
    ap.add_argument("--out", required=True, help="Output model path (joblib)")
    args = ap.parse_args()

    X, y = load_data(args.data)
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    clf = LogisticRegression(max_iter=1000, class_weight="balanced")
    clf.fit(Xtr, ytr)
    print(classification_report(yte, clf.predict(Xte)))

    # ✅ Ensure output folder exists before saving
    os.makedirs(os.path.dirname(args.out), exist_ok=True)

    joblib.dump(clf, args.out)
    print(f"✅ Saved model to {args.out}")

if __name__ == "__main__":
    main()
