import pandas as pd
import plotly.express as px
import streamlit as st

from services.mongo_service import get_mongo_client, get_flows_collection
from services.neo4j_service import get_neo4j_driver
from services.redis_service import get_redis_client

st.set_page_config(page_title="IoT Sentinel — Security", layout="wide")
st.title("Security Analysis")
st.caption("Analyse comportementale : Attaquants, Cibles, Protocoles et Alertes")

# ------------------------------------------------------------------
# Connexions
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

# ------------------------------------------------------------------
# Requêtes Neo4j : Top Attaquants et Top Cibles
# ------------------------------------------------------------------

@st.cache_data(ttl=300)
def get_top_attackers():
    query = """
    MATCH (a:Host)-[r:COMMUNICATES_WITH]->(b:Host)
    WHERE r.edge_class IN ['malicious', 'mixed']
    RETURN a.ip AS ip, a.scenario AS scenario, 
           count(r) AS malicious_edges, sum(r.flows) AS total_flows
    ORDER BY malicious_edges DESC LIMIT 10
    """
    driver = neo4j_driver()
    with driver.session() as session:
        result = session.run(query)
        return pd.DataFrame([dict(record) for record in result])

@st.cache_data(ttl=300)
def get_top_targets():
    query = """
    MATCH (a:Host)-[r:COMMUNICATES_WITH]->(b:Host)
    WHERE r.edge_class IN ['malicious', 'mixed']
    RETURN b.ip AS ip, b.scenario AS scenario, 
           count(r) AS malicious_edges, sum(r.flows) AS total_flows
    ORDER BY malicious_edges DESC LIMIT 10
    """
    driver = neo4j_driver()
    with driver.session() as session:
        result = session.run(query)
        return pd.DataFrame([dict(record) for record in result])

@st.cache_data(ttl=300)
def get_scanner_behavior():
    """Récupère les IPs sources avec leur nombre de destinations distinctes."""
    query = """
    MATCH (h:Host)
    WHERE h.is_source = true AND h.distinct_dst_ips IS NOT NULL
    RETURN h.ip AS ip, 
           h.scenario AS scenario,
           h.distinct_dst_ips AS distinct_dst, 
           h.flows AS total_flows,
           h.malicious_flows AS malicious_flows
    """
    driver = neo4j_driver()
    with driver.session() as session:
        result = session.run(query)
        return pd.DataFrame([dict(record) for record in result])

# ------------------------------------------------------------------
# Requêtes MongoDB : Protocoles, États, Ports
# ------------------------------------------------------------------

@st.cache_data(ttl=300)
def get_malicious_protocols():
    col = get_flows_collection(mongo_client())
    pipeline = [
        {"$match": {"label_normalized": "malicious"}},
        {"$group": {"_id": "$proto", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}
    ]
    return pd.DataFrame(list(col.aggregate(pipeline)))

@st.cache_data(ttl=300)
def get_malicious_states():
    col = get_flows_collection(mongo_client())
    pipeline = [
        {"$match": {"label_normalized": "malicious"}},
        {"$group": {"_id": "$conn_state", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}}
    ]
    return pd.DataFrame(list(col.aggregate(pipeline)))

@st.cache_data(ttl=300)
def get_malicious_ports():
    col = get_flows_collection(mongo_client())
    pipeline = [
        {"$match": {"label_normalized": "malicious"}},
        {"$group": {"_id": "$dst_port", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10}
    ]
    return pd.DataFrame(list(col.aggregate(pipeline)))

# ------------------------------------------------------------------
# Requêtes Redis : Alertes
# ------------------------------------------------------------------

@st.cache_data(ttl=60)
def get_alerts_timeline():
    client = redis_client()
    alerts = client.xrange("iot:v1:alerts:5m")
    if not alerts:
        return pd.DataFrame()
    
    rows = []
    for alert_id, fields in alerts:
        rows.append({
            "id": alert_id,
            "scenario": fields.get("scenario"),
            "window_key": fields.get("window_key"),
            "flows": float(fields.get("flows", 0)),
            "malicious_flows": float(fields.get("malicious_flows", 0)),
            "ratio": float(fields.get("malicious_ratio", 0)) * 100
        })
    df = pd.DataFrame(rows)
    # On extrait le timestamp (ms) de l'ID Redis (ex: 1712345678901-0)
    df["timestamp"] = pd.to_datetime(df["id"].str.split("-").str[0].astype(float), unit="ms")
    return df.sort_values("timestamp")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 1. Top Attackers & Targets (Neo4j)
# ------------------------------------------------------------------

st.markdown("### Top Attackers vs Top Targets")

col1, col2 = st.columns(2)

with col1:
    st.markdown("#### Top 10 Attackers")
    attackers = get_top_attackers()
    if not attackers.empty:
        fig = px.bar(
            attackers, x="malicious_edges", y="ip", orientation="h",
            color="malicious_edges", color_continuous_scale="Reds",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Aucun attaquant trouvé dans Neo4j.")

with col2:
    st.markdown("#### Top 10 Targets")
    targets = get_top_targets()
    if not targets.empty:
        fig = px.bar(
            targets, x="malicious_edges", y="ip", orientation="h",
            color="malicious_edges", color_continuous_scale="OrRd",
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Aucune cible trouvée dans Neo4j.")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 2. Scanner Behavior (Neo4j)
# ------------------------------------------------------------------

st.markdown("###  Détection de comportement de Scan")
st.caption(
    "Chaque point est une IP source. Plus un point est à droite, plus l'IP contacte "
    "de destinations différentes (comportement typique d'un scanner). "
    "Plus un point est en haut, plus l'IP génère de flux malveillants. "
)

scanners = get_scanner_behavior()

if not scanners.empty:
    # On filtre les IPs avec au moins 2 destinations pour éviter les valeurs isolées
    scanners = scanners[scanners["distinct_dst"] > 1].copy()
    
    # Calcul du ratio d'attaque
    scanners["malicious_pct"] = (
        scanners["malicious_flows"] / scanners["total_flows"].replace(0, 1)
    ) * 100
    
    # On garde les IPs avec au moins 10 flux pour la lisibilité
    scanners = scanners[scanners["total_flows"] >= 10]

    fig = px.scatter(
        scanners,
        x="distinct_dst",
        y="total_flows",
        color="malicious_pct",
        color_continuous_scale=["#16a34a", "#dc2626"],
        hover_name="ip",
        hover_data=["scenario", "distinct_dst", "total_flows", "malicious_pct"],
        labels={
            "distinct_dst": "Nombre de destinations distinctes (Log)",
            "total_flows": "Volume de flux (Log)",
            "malicious_pct": "% Malicious"
        },
        title="Comportement de scan : destinations distinctes vs volume de flux"
    )
    fig.update_xaxes(type="log")
    fig.update_yaxes(type="log")
    st.plotly_chart(fig, use_container_width=True)

   
else:
    st.info("Aucune donnée de scanner trouvée dans Neo4j.")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 3. Protocoles et États (MongoDB)
# ------------------------------------------------------------------

st.markdown("###  Caractéristiques des flux malveillants")


col3, col4 = st.columns(2)

with col3:
    st.markdown("#### Protocoles utilisés par les attaques")
    proto_df = get_malicious_protocols()
    if not proto_df.empty:
        fig_proto = px.bar(
            proto_df, 
            x="_id", 
            y="count", 
            title="Répartition des protocoles",
            labels={"_id": "Protocole", "count": "Nombre de flux (Log)"},
            text="count"
        )
        fig_proto.update_traces(texttemplate='%{text:,}', textposition='outside')
        fig_proto.update_yaxes(type="log")
        st.plotly_chart(fig_proto, use_container_width=True)
        
        st.info("Les attaques utilisent massivement TCP. Le UDP reste très minoritaire dans ce dataset.")

with col4:
    st.markdown("#### États de connexion")
    state_df = get_malicious_states()
    if not state_df.empty:
        state_labels = {
            "S0": "S0 (Pas de réponse - Scan)",
            "OTH": "OTH (Comportement inhabituel)",
            "REJ": "REJ (Rejeté)",
            "SF": "SF (Terminé normalement)",
            "RSTO": "RSTO (Reset par l'attaquant)"
        }
        state_df["label"] = state_df["_id"].map(state_labels).fillna(state_df["_id"])
        
        fig_state = px.bar(
            state_df.head(5),
            x="label", 
            y="count", 
            title="Top 5 des états de connexion ",
            labels={"label": "État de connexion", "count": "Nombre de flux"},
            text="count"
        )
        fig_state.update_traces(texttemplate='%{text:,}', textposition='outside')
        fig_state.update_yaxes(type="log")
        st.plotly_chart(fig_state, use_container_width=True)
        
        st.info("**S0** domine largement : cela signifie que la majorité des attaques sont des **Scans de ports** (le pirate envoie un paquet, mais le serveur ne répond pas car le port est fermé).")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 4. Ports ciblés (MongoDB)
# ------------------------------------------------------------------

st.markdown("###  Top 10 des ports ciblés par les attaques")
st.caption("Les ports de destination les plus fréquents dans les flux malveillants.")

ports_df = get_malicious_ports()
if not ports_df.empty:
    fig = px.bar(
        ports_df, x="_id", y="count", 
        title="Top 10 des ports de destination (Malicious)",
        labels={"_id": "Port", "count": "Nombre de flux"},
        text="count"
    )
    fig.update_xaxes(type="category")
    fig.update_traces(texttemplate='%{text:,}', textposition='outside')
    st.plotly_chart(fig, use_container_width=True)
    st.info(
        "Les ports les plus ciblés (23 pour Telnet, 22 pour SSH, 80 pour HTTP) "
        "correspondent aux services les plus couramment attaqués sur les appareils IoT."
    )

