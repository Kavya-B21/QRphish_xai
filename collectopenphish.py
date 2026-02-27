import requests
import pandas as pd

# 1. Download OpenPhish feed
print("📥 Downloading OpenPhish feed...")
url = "https://openphish.com/feed.txt"
response = requests.get(url)

if response.status_code == 200:
    lines = response.text.strip().split("\n")

    # Save raw feed.txt
    with open("data/feed.txt", "w") as f:
        f.write("\n".join(lines))
    print("✅ Saved raw feed → data/feed.txt")

    # 2. Convert to phishing dataset
    phishing = [[line.strip(), 1] for line in lines]  # 1 = malicious
    df_phish = pd.DataFrame(phishing, columns=["url", "label"])
    df_phish.to_csv("data/phish_openphish.csv", index=False)
    print("✅ Saved phishing dataset → data/phish_openphish.csv")

    # 3. Add some safe URLs
    benign = [
        "https://google.com",
        "https://github.com",
        "https://wikipedia.org",
        "https://bbc.com",
        "https://openai.com"
    ]
    df_benign = pd.DataFrame([[u, 0] for u in benign], columns=["url", "label"])

    # 4. Merge phishing + benign
    df_final = pd.concat([df_phish, df_benign], ignore_index=True)
    df_final.to_csv("data/demo_urls.csv", index=False)
    print("✅ Final dataset saved → data/demo_urls.csv")

else:
    print("❌ Failed to fetch feed:", response.status_code)
