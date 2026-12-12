import pandas as pd
import plotly.express as px  # <-- LA LIGNE QUI MANQUAIT
import streamlit as st
import streamlit.components.v1 as components
from pyvis.network import Network
import tempfile

from services.neo4j_service import get_neo4j_driver

st.set_page_config(page_title="IoT Sentinel — Network Graph", layout="wide")
st.title("Network Graph")
st.caption("Visualisation des communications entre les machines")

# ------------------------------------------------------------------
# Connexion Neo4j
# ------------------------------------------------------------------

@st.cache_resource
def neo4j_driver():
    return get_neo4j_driver()

# ------------------------------------------------------------------
# Requêtes Neo4j
# ------------------------------------------------------------------

@st.cache_data(ttl=300)
def get_graph_kpis():
    """KPIs globaux du graphe."""
    query = """
    MATCH (h:Host)
    WITH count(h) AS nodes
    MATCH ()-[r:COMMUNICATES_WITH]->()
    RETURN nodes, count(r) AS relationships,
           sum(CASE WHEN r.edge_class = 'malicious' THEN 1 ELSE 0 END) AS malicious_edges,
           sum(CASE WHEN r.edge_class = 'benign' THEN 1 ELSE 0 END) AS benign_edges,
           sum(CASE WHEN r.edge_class = 'mixed' THEN 1 ELSE 0 END) AS mixed_edges
    """
    driver = neo4j_driver()
    with driver.session() as session:
        result = session.run(query).single()
        return dict(result)

@st.cache_data(ttl=300)
def get_scenarios():
    """Liste des scénarios disponibles."""
    query = "MATCH (h:Host) RETURN DISTINCT h.scenario AS scenario ORDER BY scenario"
    driver = neo4j_driver()
    with driver.session() as session:
        return [r["scenario"] for r in session.run(query)]

@st.cache_data(ttl=300)
def get_top_hubs(limit=10):
    """Top des machines ayant le plus de connexions."""
    query = f"""
    MATCH (h:Host)-[r:COMMUNICATES_WITH]-()
    WHERE h.is_hub = true
    RETURN h.ip AS ip, h.scenario AS scenario,
           count(r) AS connections, h.distinct_dst_ips AS distinct_dst
    ORDER BY connections DESC LIMIT {limit}
    """
    driver = neo4j_driver()
    with driver.session() as session:
        return pd.DataFrame([dict(r) for r in session.run(query)])

@st.cache_data(ttl=300)
def get_subgraph(scenario, edge_type, limit=200):
    """
    Récupère un sous-graphe filtré (maximum 'limit' relations).
    On ne prend que les scénarios et types demandés.
    """
    # Construction dynamique de la clause WHERE
    where_clauses = ["a.scenario = $scenario"]
    if edge_type != "all":
        where_clauses.append("r.edge_class = $edge_type")
    
    where_str = " AND ".join(where_clauses)
    
    query = f"""
    MATCH (a:Host)-[r:COMMUNICATES_WITH]->(b:Host)
    WHERE {where_str}
    RETURN a.ip AS src, a.scenario AS src_scenario, a.is_hub AS src_hub,
           b.ip AS dst, b.scenario AS dst_scenario, b.is_hub AS dst_hub,
           r.edge_class AS edge_class, r.flows AS flows, r.proto AS proto
    LIMIT {limit}
    """
    driver = neo4j_driver()
    with driver.session() as session:
        result = session.run(query, scenario=scenario, edge_type=edge_type)
        return pd.DataFrame([dict(r) for r in result])
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 1. Graph KPIs
# ------------------------------------------------------------------

st.markdown("###  Graph KPIs")
kpis = get_graph_kpis()

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Nodes", f"{kpis['nodes']:,}")
c2.metric("Relationships", f"{kpis['relationships']:,}")
c3.metric("Malicious Edges", f"{kpis['malicious_edges']:,}")
c4.metric("Benign Edges", f"{kpis['benign_edges']:,}")
c5.metric("Mixed Edges", f"{kpis['mixed_edges']:,}")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 2. Network Visualization (Sous-graphe)
# ------------------------------------------------------------------

st.markdown("###  Visualisation du Réseau")

# Filtres
col_f1, col_f2 = st.columns(2)

with col_f1:
    scenarios_list = get_scenarios()
    selected_scenario = st.selectbox("Sélectionner un scénario", scenarios_list)

with col_f2:
    edge_type = st.selectbox(
        "Type de communication",
        ["all", "malicious", "benign", "mixed"],
        format_func=lambda x: {
            "all": "Toutes les communications",
            "malicious": "Malveillantes (Rouge)",
            "benign": "Bénignes (Vert)",
            "mixed": "Mixtes (Orange)"
        }[x]
    )

# Récupération du sous-graphe
df_sub = get_subgraph(selected_scenario, edge_type, limit=200)

if not df_sub.empty:
    st.markdown(f"**Sous-graphe : {len(df_sub)} relations affichées**")
    
    # Création du graphe Pyvis
    net = Network(height="600px", width="100%", bgcolor="#ffffff", font_color="black", directed=True)
    
    # Configuration physique (pour que ce soit joli)
    net.set_options("""
    var options = {
      "physics": {
        "barnesHut": {
          "gravitationalConstant": -8000,
          "springLength": 200
        },
        "stabilization": {"iterations": 100}
      }
    }
    """)
    
    # Couleurs par type de relation
    edge_colors = {
        "malicious": "#dc2626",  # Rouge
        "benign": "#16a34a",     # Vert
        "mixed": "#f59e0b"       # Orange
    }
    
    # Ajout des nœuds et des arêtes
    added_nodes = set()
    
    for _, row in df_sub.iterrows():
        src = row["src"]
        dst = row["dst"]
        
        # Ajout du nœud source (si pas déjà ajouté)
        if src not in added_nodes:
            color = "#dc2626" if row["src_hub"] else "#3b82f6"
            net.add_node(src, label=src, title=f"Scénario: {row['src_scenario']}\nHub: {row['src_hub']}", color=color, size=20)
            added_nodes.add(src)
        
        # Ajout du nœud destination
        if dst not in added_nodes:
            color = "#dc2626" if row["dst_hub"] else "#3b82f6"
            net.add_node(dst, label=dst, title=f"Scénario: {row['dst_scenario']}\nHub: {row['dst_hub']}", color=color, size=20)
            added_nodes.add(dst)
        
        # Ajout de l'arête
        color = edge_colors.get(row["edge_class"], "#9ca3af")
        net.add_edge(
            src, dst, 
            color=color, 
            title=f"Type: {row['edge_class']}\nFlux: {row['flows']}\nProto: {row['proto']}",
            width=2
        )
    
    # Sauvegarde temporaire et affichage
    with tempfile.NamedTemporaryFile(delete=False, suffix=".html") as f:
        net.save_graph(f.name)
        components.html(open(f.name, "r", encoding="utf-8").read(), height=650)
    
    # Légende
    st.markdown("""
    **Légende :**
    - 🔵 Nœud bleu = Machine normale
    - 🔴 Nœud rouge = Hub (machine avec beaucoup de connexions)
    - 🔴 Arête rouge = Communication malveillante
    - 🟢 Arête verte = Communication bénigne
    - 🟠 Arête orange = Communication mixte (bénin + malveillant)
    """)
else:
    st.warning("Aucune relation trouvée pour ces filtres. Essaie un autre scénario ou type de communication.")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 3. Communication Types (MongoDB / Neo4j)
# ------------------------------------------------------------------

st.markdown("### Répartition des types de communication")

if kpis["relationships"] > 0:
    df_types = pd.DataFrame([
        {"Type": "Malicious", "Count": kpis["malicious_edges"], "Color": "#dc2626"},
        {"Type": "Benign", "Count": kpis["benign_edges"], "Color": "#16a34a"},
        {"Type": "Mixed", "Count": kpis["mixed_edges"], "Color": "#f59e0b"},
    ])
    
    # On retire les types avec 0 (pour éviter un camembert vide)
    df_types = df_types[df_types["Count"] > 0]
    
    fig_types = px.pie(
        df_types, 
        names="Type", 
        values="Count", 
        color="Type",
        color_discrete_map={"Malicious": "#dc2626", "Benign": "#16a34a", "Mixed": "#f59e0b"},
        title="Proportion des types de communication dans le graphe"
    )
    fig_types.update_traces(textposition='inside', textinfo='percent+label')
    st.plotly_chart(fig_types, use_container_width=True)
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 4. Top Hubs
# ------------------------------------------------------------------

st.markdown("### Top 10 des Machines les plus connectées")

top_hubs = get_top_hubs(limit=10)

if not top_hubs.empty:
    fig_hubs = px.bar(
        top_hubs,
        x="connections",
        y="ip",
        orientation="h",
        color="distinct_dst",
        color_continuous_scale="Reds",
        hover_data=["scenario", "distinct_dst"],
        labels={"connections": "Nombre de connexions", "ip": "Adresse IP", "distinct_dst": "Destinations distinctes"},
        title="Top 10 des machines avec le plus de connexions"
    )
    st.plotly_chart(fig_hubs, use_container_width=True)
    
    st.dataframe(
        top_hubs[["scenario", "ip", "connections", "distinct_dst"]],
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("Aucun Hub trouvé dans le graphe.")