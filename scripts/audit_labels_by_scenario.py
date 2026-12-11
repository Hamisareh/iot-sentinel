
from pathlib import Path
from collections import Counter

import pyarrow.parquet as pq

ROOT = Path(
    r"C:\Users\sarah\Downloads\IoT-23-Dataset\processed\full_dataset"
)

files = sorted(ROOT.glob("*/*.parquet"))

counts = {}

for i, file in enumerate(files, start=1):
    parquet = pq.ParquetFile(file)

    for batch in parquet.iter_batches(
        columns=["scenario", "label_normalized"],
        batch_size=250_000
    ):
        scenarios = batch.column("scenario").to_pylist()
        labels = batch.column("label_normalized").to_pylist()

        for scenario, label in zip(scenarios, labels):
            if scenario not in counts:
                counts[scenario] = Counter()

            counts[scenario][label] += 1

    if i % 200 == 0 or i == len(files):
        print(f"Processed: {i}/{len(files)}")

print("\n========== LABELS BY SCENARIO ==========")

for scenario in sorted(counts):
    benign = counts[scenario]["benign"]
    malicious = counts[scenario]["malicious"]
    total = benign + malicious

    print(f"\n{scenario}")
    print(f"  Total:     {total:,}")
    print(f"  Benign:    {benign:,} ({benign / total * 100:.2f}%)")
    print(f"  Malicious: {malicious:,} ({malicious / total * 100:.2f}%)")
