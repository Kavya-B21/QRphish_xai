from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
from qrphish.qrdecode import decode_qr
from qrphish.payloads import parse
from qrphish.urltools import normalize_url, resolve_redirects
from qrphish.heuristic import evaluate
from qrphish.explain import summarize_heuristic
from qrphish.ml.model import predict_with_explain
import os
import joblib

app = Flask(__name__)
CORS(app)
logging.basicConfig(level=logging.DEBUG)

def _friendly_feature_name(fname: str) -> str:
    names = {
        "len_url": "URL length",
        "num_digits": "Number of digits",
        "num_specials": "Special characters",
        "has_ip_host": "IP host (raw IP used)",
        "num_subdomains": "Number of subdomains",
        "tld_len": "TLD length",
        "path_depth": "Path depth",
        "contains_suspicious_word": "Suspicious keyword",
        "uses_http": "Uses HTTP (not HTTPS)",
        "has_at_symbol": "Contains '@' symbol",
        "has_long_query": "Long query string"
    }
    return names.get(fname, fname)

def _explain_prediction(feature_values: dict, top_contributors: list, proba: float, redirect_hops: int = 0) -> list:
    reasons = []

    if feature_values.get("contains_suspicious_word", 0):
        reasons.append("Contains suspicious words (e.g. 'login', 'verify', 'account').")

    if feature_values.get("uses_http", 0):
        reasons.append("Site uses insecure HTTP instead of HTTPS.")

    if feature_values.get("has_ip_host", 0):
        reasons.append("Host is an IP address rather than a normal domain.")

    if feature_values.get("has_at_symbol", 0):
        reasons.append("URL contains an '@' symbol which can mask the real host.")

    if feature_values.get("has_long_query", 0):
        reasons.append("Very long query string present in the URL.")

    l = feature_values.get("len_url", 0)
    if l >= 150:
        reasons.append("URL is unusually long (very high risk indicator).")
    elif l >= 75:
        reasons.append("URL is long (may be suspicious).")

    if feature_values.get("num_subdomains", 0) > 2:
        reasons.append("Many subdomains (could be used to impersonate domains).")

    if feature_values.get("num_specials", 0) > 6:
        reasons.append("Contains many special characters (obfuscation).")

    if redirect_hops >= 3:
        reasons.append(f"Multiple redirects detected (hops={redirect_hops}).")

    if not reasons and top_contributors:
        reasons.append("No obvious rule-based flags — model relied on feature contributions below.")

    if top_contributors:
        reasons.append("Top contributors (feature → contribution):")
        for name, contrib in top_contributors[:5]:
            fname = _friendly_feature_name(name)
            sign = "increases" if contrib > 0 else "decreases"
            reasons.append(f"  • {fname}: {contrib:+.2f} ({sign} risk)")

    if proba >= 0.85:
        reasons.insert(0, "High model confidence that this is malicious.")
    elif proba >= 0.6:
        reasons.insert(0, "Moderate model confidence that this is malicious.")
    else:
        reasons.insert(0, "Model leans toward benign but check details below.")

    return reasons

@app.route('/analyze', methods=['POST'])
def analyze():
    try:
        mode = request.form.get('mode', 'Heuristic')
        input_type = request.form.get('input_type', 'url')
        url = request.form.get('url', '')

        if not url:
            return jsonify({'error': 'No URL provided'}), 400

        print(f"Received URL: {url}")
        norm = normalize_url(url)
        print(f"Normalized URL: {norm}")
        final, hops = resolve_redirects(norm)
        print(f"Final URL: {final}, hops: {hops}")

        response = {
            'url': str(url),
            'normalized': str(norm),
            'final': str(final),
            'hops': hops,
        }

        if mode == 'Heuristic':
            result, details = evaluate(final, redirect_hops=hops)
            print(f"Heuristic result: {result}, details: {details}")
            response['prediction'] = result
            response['method'] = 'heuristic'
            response['score'] = details.get('total', None)
            response['summary'] = summarize_heuristic(details)
        else:
            model_path = "models/logreg.joblib"
            if os.path.exists(model_path):
                result, info = predict_with_explain(final, model_path)
                proba = info.get("proba_malicious", 0.0)
                feats = info.get("feature_values", {})
                top = info.get("top_contributors", [])

                print(f"ML result: {result}, proba: {proba}")
                response['prediction'] = result
                response['method'] = 'ml'
                response['probability'] = proba
                response['features'] = feats
                response['top_contributors'] = [
                    {'name': _friendly_feature_name(name), 'value': val} for name, val in top
                ]
                response['explanation'] = _explain_prediction(feats, top, proba, redirect_hops=hops)
            else:
                return jsonify({'error': 'ML model not available. Please train first.'}), 500

        return jsonify(response)
    except Exception as e:
        print(f"Error in analyze: {e}")
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True)
