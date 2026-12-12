import pandas as pd

df = pd.read_parquet(r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\export\minute_stats.parquet")

# Calcul du Benign par scénario
df["benign"] = df["flows"] - df["malicious_flows"]

# Somme par scénario
stats = df.groupby("scenario").agg({
    "flows": "sum",
    "malicious_flows": "sum",
    "benign": "sum"
}).sort_values("benign", ascending=False)

print(stats.head(5))