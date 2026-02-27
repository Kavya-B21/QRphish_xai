import argparse
from .qrdecode import decode_qr
from .payloads import parse
from .urltools import normalize_url, resolve_redirects
from .heuristic import evaluate as heuristic_eval
from .explain import summarize_heuristic
from .ml.model import predict_with_explain

def cmd_scan(args):
    payloads = decode_qr(args.image)
    if not payloads:
        print("No QR payloads found")
        return 1
    for i, p in enumerate(payloads, 1):
        print(f"[QR#{i}] Raw payload: {p!r}")
        pp = parse(p)
        print(f"  Type: {pp.type}; Primary: {pp.primary}")
        if pp.urls:
            for u in pp.urls:
                run_detection(u, args)
    return 0

def run_detection(url, args):
    norm = normalize_url(url)
    final, hops = (norm, 0)
    if not args.no_redirects:
        final, hops = resolve_redirects(norm)
    print(f"  URL: {url}\n  Normalized: {norm}\n  Final(after redirects): {final} (hops={hops})")
    dec, details = heuristic_eval(final, redirect_hops=hops)
    print(f"  Heuristic => {dec.upper()} (score={details['total']:.1f})")
    for m in summarize_heuristic(details):
        print(f"    - {m}")
    if args.use_ml and args.model:
        pred, info = predict_with_explain(final, args.model)
        print(f"  ML => {pred.upper()} (p_mal={info['proba_malicious']:.2f})")
        if info['top_contributors']:
            print("    Top contributors (coef*value):")
            for name,val in info['top_contributors']:
                print(f"      {name}: {val:+.3f}")

def cmd_detect(args):
    pp = parse(args.input)
    # Always show payload type
    print(f"Payload type: {pp.type}")
    if pp.primary:
        print(f"Primary: {pp.primary}")

    if pp.type == "url":
        run_detection(pp.primary, args)
    else:
        if pp.urls:
            print(f"Found URLs in payload: {pp.urls}")
            for u in pp.urls:
                run_detection(u, args)
        else:
            print("No URLs found in payload.")


def build_parser():
    ap = argparse.ArgumentParser(prog="qrphish", description="QR Phishing Detection with Explainable AI")
    sub = ap.add_subparsers(dest="cmd")

    ap_scan = sub.add_parser("scan", help="Scan QR image and detect")
    ap_scan.add_argument("--image", required=True, help="Path to image")
    ap_scan.add_argument("--no-redirects", action="store_true", help="Do not resolve redirects")
    ap_scan.add_argument("--use-ml", action="store_true", help="Use ML model for detection")
    ap_scan.add_argument("--model", help="Path to joblib model")
    ap_scan.set_defaults(func=cmd_scan)

    ap_detect = sub.add_parser("detect", help="Detect from a raw input (URL/text/wifi/calendar)")
    ap_detect.add_argument("--input", required=True, help="Raw input string")
    ap_detect.add_argument("--no-redirects", action="store_true", help="Do not resolve redirects")
    ap_detect.add_argument("--use-ml", action="store_true", help="Use ML model for detection")
    ap_detect.add_argument("--model", help="Path to joblib model")
    ap_detect.set_defaults(func=cmd_detect)
    return ap

def main():
    ap = build_parser()
    args = ap.parse_args()
    if not hasattr(args, "func"):
        ap.print_help()
        return 2
    return args.func(args)

if __name__ == "__main__":
    raise SystemExit(main())
