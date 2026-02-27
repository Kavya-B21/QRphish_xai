from flask import Flask, request, jsonify
from flask_cors import CORS
from qrphish.qrdecode import decode_qr
from qrphish.payloads import parse
from qrphish.urltools import normalize_url, resolve_redirects
from qrphish.heuristic import evaluate
from qrphish.explain import summarize_heuristic
from qrphish.ml.model import predict_with_explain
import os
import joblib
import tempfile

app = Flask(__name__)
CORS(app)  # Allow CORS for React

model_path = "models/logreg.joblib"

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

def analyze_url(url: str, mode: str):
    norm = normalize_url(url)
    final, hops = resolve_redirects(norm)

    result = {
        "payload_type": "url" if (url and url.strip() != "") else "wifi",
        "url": url,
        "normalized": norm,
        "final": final,
        "hops": hops
    }

    if mode == "Heuristic":
        res, details = evaluate(final, redirect_hops=hops)
        result["method"] = "Heuristic"
        result["prediction"] = res
        result["score"] = details['total']
        result["summary"] = summarize_heuristic(details)
        result["details"] = details
    elif os.path.exists(model_path):
        res, info = predict_with_explain(final, model_path)
        proba = info.get("proba_malicious", 0.0)
        feats = info.get("feature_values", {})
        top = info.get("top_contributors", [])

        result["method"] = "ML"
        result["prediction"] = res
        result["probability"] = proba
        result["explanation"] = _explain_prediction(feats, top, proba, redirect_hops=hops)
        result["top_contributors"] = [{"name": _friendly_feature_name(name), "value": val} for name, val in top]
        result["features"] = {k: v for k, v in feats.items()}
    else:
        result["error"] = "No ML model available."

    return result

@app.route('/analyze', methods=['POST'])
def analyze():
    mode = request.form.get('mode', 'Heuristic')
    input_type = request.form.get('input_type')

    if input_type == 'url':
        url = request.form.get('url')
        if not url:
            return jsonify({"error": "URL required"}), 400
        result = analyze_url(url, mode)
    elif input_type == 'qr':
        file = request.files.get('file')
        if not file:
            return jsonify({"error": "File required"}), 400
        with tempfile.NamedTemporaryFile(delete=False, suffix='.png') as tmp:
            file.save(tmp.name)
            tmp.close()  # Close the file so it can be accessed by decode_qr
            payloads = decode_qr(tmp.name)
            os.unlink(tmp.name)
        if not payloads:
            return jsonify({"error": "No QR code detected"}), 400
        results = []
        for payload in payloads:
            parsed = parse(payload)
            if parsed.type == "url" and parsed.primary:
                results.append(analyze_url(parsed.primary, mode))
            elif parsed.type == "wifi":
                # Evaluate WiFi heuristic
                wifi_decision, wifi_details = evaluate(parsed.__dict__, payload_type="wifi")
                # Evaluate URL heuristic on any URLs extracted from WiFi payload
                url_results = []
                for url in parsed.urls:
                    url_results.append(analyze_url(url, mode))
                results.append({
                    "payload": parsed,
                    "payload_raw": parsed.raw,
                    "type": "wifi",
                    "payload_type": "wifi",
                    "wifi_prediction": wifi_decision,
                    "wifi_score": wifi_details.get("total", 0),
                    "wifi_summary": wifi_details.get("contributors", []),
                    "wifi_details": wifi_details,
                    "url_results": url_results
                })
            else:
                results.append({"payload": parsed, "type": "non-url"})
        result = results[0] if results else {"error": "No valid URL in QR"}
    else:
        return jsonify({"error": "Invalid input_type"}), 400

    return jsonify(result)

if __name__ == '__main__':
    app.run(debug=True)
