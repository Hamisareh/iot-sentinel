import json
from pathlib import Path

import streamlit as st

from services.mongo_service import get_mongo_client, get_flows_collection
from services.neo4j_service import get_neo4j_driver
from services.redis_service import get_redis_client

# Chemins
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATASET_STATS = PROJECT_ROOT / "data" / "export" / "dataset_stats.json"

st.set_page_config(page_title="IoT Sentinel — Overview", layout="wide")
st.title("IoT Sentinel Dashboard")
st.markdown(
    '<div class="main-subtitle">'
    'Monitor, analyze and detect suspicious IoT network activity.'
    '</div>',
    unsafe_allow_html=True
)
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# Connexions (cachées)
# ------------------------------------------------------------------

@st.cache_resource
def mongo_client():
    return get_mongo_client()

@st.cache_resource
def neo4j_driver():
    return get_neo4j_driver()

@st.cache_resource
def redis_client():
    return get_redis_client()

@st.cache_data(ttl=300)
def load_dataset_stats():
    if not DATASET_STATS.exists():
        return None
    return json.loads(DATASET_STATS.read_text())

@st.cache_data(ttl=60)
def get_mongo_counts():
    col = get_flows_collection(mongo_client())
    return {
        "documents": col.count_documents({}),
        "scenarios": len(col.distinct("scenario")),
    }

@st.cache_data(ttl=60)
def get_neo4j_counts():
    driver = neo4j_driver()
    with driver.session() as s:
        nodes = s.run("MATCH (n:Host) RETURN count(n) AS c").single()["c"]
        rels = s.run(
            "MATCH ()-[r:COMMUNICATES_WITH]->() RETURN count(r) AS c"
        ).single()["c"]
    return {"nodes": nodes, "relationships": rels}

@st.cache_data(ttl=60)
def get_redis_counts():
    client = redis_client()
    streams = 0
    events = 0
    for key in client.scan_iter(match="iot:v1:stream:minutes:*"):
        streams += 1
        events += client.xlen(key)
    keys = client.dbsize()
    mem = client.info("memory")["used_memory"] / (1024 ** 2)
    return {
        "streams": streams,
        "stream_events": events,
        "keys": keys,
        "memory_mb": round(mem, 1),
    }

# ------------------------------------------------------------------
# Helper : barre colorée HTML
# ------------------------------------------------------------------

def colored_bar(label, pct, color):
    st.markdown(
        f"""
        <div style="margin-bottom: 0.8rem;">
            <div style="display: flex; justify-content: space-between;
                        font-size: 0.9rem; margin-bottom: 0.2rem;">
                <span>{label}</span>
                <span style="font-weight: 600;">{pct:.2f}%</span>
            </div>
            <div style="background-color: #e5e7eb; border-radius: 6px;
                        height: 22px; width: 100%; overflow: hidden;">
                <div style="background-color: {color}; height: 100%;
                            width: {pct}%; border-radius: 6px 0 0 6px;
                            transition: width 0.3s ease;"></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# ------------------------------------------------------------------
# 1. DATASET GLOBAL
# ------------------------------------------------------------------

stats = load_dataset_stats()

if stats is None:
    st.warning(
        "dataset_stats.json introuvable. Lance d'abord "
        "`python scripts/compute_dataset_stats.py`."
    )
else:
    total = stats["total_flows"]
    mal = stats["malicious_flows"]
    ben = stats["benign_flows"]
    mal_pct = 100 * mal / total if total else 0
    ben_pct = 100 * ben / total if total else 0

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Flows", f"{total:,}")
    c2.metric("Malicious Flows", f"{mal:,}", f"{mal_pct:.1f}%")
    c3.metric("Benign Flows", f"{ben:,}", f"{ben_pct:.1f}%")
    c4.metric("Scenarios", stats["scenarios"])

    st.markdown("##### Ratio Malicious / Benign")

    col_a, col_b = st.columns(2)
    with col_a:
        colored_bar("Malicious", mal_pct, "#dc2626")   # rouge
    with col_b:
        colored_bar("Benign", ben_pct, "#16a34a")      # vert

# ------------------------------------------------------------------
# 2. LES 3 BASES — statut, rôle, volume
# ------------------------------------------------------------------
# --- LIGNE À AJOUTER ---
st.divider()
# 
st.markdown("### Les bases de données")

b1, b2, b3 = st.columns(3)

# --- MongoDB ---
with b1:
    st.subheader("MongoDB")

    try:
        mongo_client().admin.command("ping")
        st.success("Connecté")
        m = get_mongo_counts()
        st.metric("Documents", f"{m['documents']:,}")
        st.metric("Scénarios", m["scenarios"])
    except Exception as e:
        st.error(f"Déconnecté : {e}")

# --- Redis ---
with b2:
    st.subheader("Redis")
    try:
        redis_client().ping()
        st.success("Connecté")
        r = get_redis_counts()
        st.metric("Clés totales", f"{r['keys']:,}")
        st.metric("Streams (scénarios)", r["streams"])
        st.metric("Événements dans les streams", f"{r['stream_events']:,}")
    except Exception as e:
        st.error(f"Déconnecté : {e}")

# --- Neo4j ---
with b3:
    st.subheader("Neo4j")

    try:
        neo4j_driver().verify_connectivity()
        st.success("Connecté")
        n = get_neo4j_counts()
        st.metric("Nœuds Host", f"{n['nodes']:,}")
        st.metric("Relations", f"{n['relationships']:,}")
    except Exception as e:
        st.error(f"Déconnecté : {e}")

