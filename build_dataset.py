# build_dataset.py
import os, random, argparse, requests
import pandas as pd

OPENPHISH_FEED = "https://openphish.com/feed.txt"
random.seed(42)

SAFE_DOMAINS = [
    "google.com","wikipedia.org","github.com","bbc.com","openai.com","microsoft.com",
    "apple.com","cloudflare.com","python.org","stackoverflow.com","yahoo.com","bing.com",
    "amazon.com","nytimes.com","reddit.com","linkedin.com","mozilla.org","khanacademy.org",
    "coursera.org","mit.edu","stanford.edu","gnu.org","pypi.org","oracle.com","ibm.com",
    "spotify.com","dropbox.com","zoom.us","whatsapp.com","telegram.org","slack.com",
    "medium.com","notion.so","duckduckgo.com","fast.com"
]

def expand_benign(domain: str) -> list:
    base = f"https://{domain}"
    www = f"https://www.{domain}"
    long_q = f"{base}/search?q=example&ref=home&utm_source=newsletter&utm_medium=email&utm_campaign=test"
    deep = f"{base}/docs/getting-started/quickstart/overview"
    about = f"{www}/about"
    helpu = f"{base}/help"
    return [base, www, long_q, deep, about, helpu]

def download_openphish(out_txt: str) -> list:
    print("Downloading OpenPhish feed…")
    r = requests.get(OPENPHISH_FEED, timeout=30)
    r.raise_for_status()
    lines = [ln.strip() for ln in r.text.splitlines() if ln.strip()]
    os.makedirs(os.path.dirname(out_txt), exist_ok=True)
    with open(out_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Saved raw feed -> {out_txt} ({len(lines)} urls)")
    return lines

def build_dataset(mal_count: int, ben_count: int):
    os.makedirs("data", exist_ok=True)
    # 1) malicious from OpenPhish
    phish_lines = download_openphish("data/feed.txt")
    phish = [{"url": u, "label": 1} for u in phish_lines]
    # 2) benign generated from safe domains
    benign_pool = []
    for d in SAFE_DOMAINS:
        benign_pool += expand_benign(d)
    benign_pool = list(dict.fromkeys(benign_pool))  # dedupe, keep order
    print(f"Generated benign pool: {len(benign_pool)} urls")

    # 3) sample balanced sets
    mal_sample = random.sample(phish, k=min(mal_count, len(phish)))
    ben_sample = random.sample(benign_pool, k=min(ben_count, len(benign_pool)))
    ben_sample = [{"url": u, "label": 0} for u in ben_sample]

    df = pd.DataFrame(mal_sample + ben_sample)
    df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)  # shuffle
    df.to_csv("data/demo_urls.csv", index=False)
    print(f"Saved balanced dataset -> data/demo_urls.csv")
    print(df["label"].value_counts())

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--malicious", type=int, default=800, help="# of phishing samples")
    ap.add_argument("--benign", type=int, default=800, help="# of benign samples")
    args = ap.parse_args()
    build_dataset(args.malicious, args.benign)
