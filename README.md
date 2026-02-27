
# QR Phishing Detection with Explainable AI (Microproject)

This microproject implements a QR-code payload scanner and a malicious-URL detection framework (inspired by predefined static features + feature-evaluation), with two novel additions:

1) **Multi-payload support**: URLs, Wi-Fi configs (`WIFI:`), plain text, and Calendar events (`VCALENDAR/VEVENT`). If non-URL payloads contain URLs (e.g., in text or calendar DESCRIPTION), they are extracted and evaluated.
2) **Explainable AI**: 
   - Heuristic path exposes a feature-score breakdown and top contributors.
   - Optional ML (Logistic Regression) provides per-feature contributions (coef × value).

## Quick Start
```bash
# Create venv
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
# source .venv/bin/activate

pip install -r requirements.txt
```

### Detect from a raw string
```bash
python -m qrphish.cli detect --input "https://bit.ly/xyz"
```

### Scan a QR image
```bash
python -m qrphish.cli scan --image samples/qr_url.png
# Replace the placeholder with a real PNG that contains a QR to test
```

### Optional: Train ML model for XAI
```bash
python -m qrphish.ml.train --data data/demo_urls.csv --out models/logreg.joblib
python -m qrphish.cli detect --input "http://shady.example" --use-ml --model models/logreg.joblib
```

## Layout
```
qrphish/
  __init__.py
  payloads.py
  qrdecode.py
  urltools.py
  features.py
  heuristic.py
  explain.py
  cli.py
  ml/
    __init__.py
    train.py
    model.py
data/
  demo_urls.csv
samples/
  qr_url.png  (placeholder - replace with a real QR PNG)
.vscode/launch.json
requirements.txt
LICENSE
```
