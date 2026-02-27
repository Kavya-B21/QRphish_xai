import pandas as pd

# Use absolute paths
phish = pd.read_csv(r"D:\qrphish_xai\data\phish_openphish.csv")
phish["label"] = 1

benign = pd.read_csv(r"D:\qrphish_xai\data\demo_urls.csv")
benign["label"] = 0

dataset = pd.concat([phish, benign], ignore_index=True)

dataset.to_csv(r"D:\qrphish_xai\data\dataset.csv", index=False)

print("✅ Dataset created at D:\\qrphish_xai\\data\\dataset.csv")
