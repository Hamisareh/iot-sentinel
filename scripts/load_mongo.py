import os
import time
from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq
from pymongo import MongoClient

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = Path(os.getenv("SAMPLE_PATH", ROOT / "data" / "sample" / "sample.parquet"))
if not SAMPLE.exists():
    raise SystemExit(f"Sample not found: {SAMPLE}\nPut sample.parquet in data/sample/")
BATCH = 50_000

RENAME = {"id.orig_h": "src_ip", "id.orig_p": "src_port",
          "id.resp_h": "dst_ip", "id.resp_p": "dst_port",
          "detailed-label": "detailed_label"}
DROP = {"local_orig", "local_resp"}

col = MongoClient("mongodb://localhost:27017")["iot_sentinel"]["flows"]
col.drop()

total, t0 = 0, time.time()
for batch in pq.ParquetFile(SAMPLE).iter_batches(batch_size=BATCH):
    ts_ns = batch.column("ts").cast(pa.int64()).to_pylist()
    docs = []
    for i, row in enumerate(batch.to_pylist()):
        doc = {RENAME.get(k, k): v for k, v in row.items()
               if v is not None and k not in DROP}
        doc["_id"] = f"{row['scenario']}:{row['uid']}"
        doc["ts_epoch"] = ts_ns[i] / 1e9
        docs.append(doc)
    col.insert_many(docs, ordered=False)
    total += len(docs)
    print(f"{total:,} inserted | {total / (time.time() - t0):,.0f} docs/s")

print("Insert time (s):", round(time.time() - t0, 1))
print("Count in Mongo:", col.count_documents({}))