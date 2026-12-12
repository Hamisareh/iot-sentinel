from collections import defaultdict

import pandas as pd
import plotly.express as px
import streamlit as st

from services.redis_service import get_redis_client

st.set_page_config(page_title="IoT Sentinel — Traffic", layout="wide")
st.title("Traffic Analysis")
st.caption("Source : Redis — statistiques agrégées par minute, par IP et par fenêtre de 5 minutes")

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# Redis (Connexion & Requêtes)
# ------------------------------------------------------------------

@st.cache_resource
def redis_client():
    return get_redis_client()

@st.cache_data(ttl=3600)
def get_traffic_kpis():
    client = redis_client()
    total_flows = total_mal = total_bytes = total_sources = 0
    scenario_flows = defaultdict(int)
    scenario_mal = defaultdict(int)
    scenario_bytes = defaultdict(int)
    per_minute = defaultdict(lambda: {"flows": 0, "malicious": 0})

    for key in client.scan_iter(match="iot:v1:minute:*", count=1000):
        h = client.hgetall(key)
        if not h:
            continue
        f = float(h.get("flows", 0))
        m = float(h.get("malicious_flows", 0))
        b = float(h.get("orig_ip_bytes", 0))
        s = float(h.get("active_sources", 0))

        total_flows += f
        total_mal += m
        total_bytes += b
        total_sources += s

        scen = h.get("scenario", "unknown")
        scenario_flows[scen] += f
        scenario_mal[scen] += m
        scenario_bytes[scen] += b

        minute = h.get("minute")
        if minute:
            per_minute[minute]["flows"] += f
            per_minute[minute]["malicious"] += m

    return {
        "total_flows": int(total_flows),
        "malicious_flows": int(total_mal),
        "total_bytes": int(total_bytes),
        "total_active_sources": int(total_sources),
        "scenario_flows": dict(scenario_flows),
        "scenario_mal": dict(scenario_mal),
        "scenario_bytes": dict(scenario_bytes),
        "per_minute": dict(per_minute),
    }

@st.cache_data(ttl=3600)
def get_unique_sources():
    """Nombre total d'IPs uniques (toutes captures confondues)."""
    client = redis_client()
    total = 0
    for key in client.scan_iter(match="iot:v1:index:ips:*"):
        total += client.zcard(key)
    return total

@st.cache_data(ttl=300)
def get_scenario_timeline(scenario):
    client = redis_client()
    events = client.xrange(f"iot:v1:stream:minutes:{scenario}")
    df = pd.DataFrame([
        {
            "minute": f["minute"],
            "flows": float(f["flows"]),
            "malicious": float(f["malicious_flows"]),
            "bytes": float(f["orig_ip_bytes"]),
        }
        for _, f in events
    ])
    if not df.empty:
        df["benign"] = df["flows"] - df["malicious"]
        df["minute"] = pd.to_datetime(df["minute"])
        df = df.sort_values("minute")
    return df

@st.cache_data(ttl=300)
def get_top_ips(top_n=10):
    """Vrai Top N global via ZUNIONSTORE (pas de biais par scénario)."""
    client = redis_client()
    keys = list(client.scan_iter(match="iot:v1:index:ips:*"))
    if not keys:
        return pd.DataFrame()

    tmp_key = "tmp:top_ips_union"
    client.zunionstore(tmp_key, keys, aggregate="MAX")
    top = client.zrevrange(tmp_key, 0, top_n - 1, withscores=True)
    client.delete(tmp_key)

    rows = []
    for k, score in top:
        parts = k.split(":")
        scen = parts[3] if len(parts) > 3 else "unknown"
        ip = parts[-1]
        h = client.hgetall(k)
        rows.append({
            "scenario": scen,
            "ip": ip,
            "flows": int(score),
            "malicious": float(h.get("malicious_flows", 0)),
            "distinct_dst": int(h.get("distinct_dst_ips", 0)),
        })
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["malicious_pct"] = (df["malicious"] / df["flows"]) * 100
    return df

@st.cache_data(ttl=300)
def get_dangerous_windows(top_n=20):
    client = redis_client()
    windows = []
    for key in client.scan_iter(match="iot:v1:window:5m:*"):
        h = client.hgetall(key)
        if not h:
            continue
        flows = float(h.get("flows", 0))
        malicious = float(h.get("malicious_flows", 0))
        if flows == 0:
            continue
        ratio = malicious / flows * 100
        windows.append({
            "scenario": h.get("scenario", "unknown"),
            "window_start": h.get("window_start", ""),
            "flows": int(flows),
            "malicious": int(malicious),
            "malicious_pct": ratio,
            "alert_generated": h.get("alert_generated") == "1",
        })
    df = pd.DataFrame(windows)
    if df.empty:
        return df
    return df.nlargest(top_n, "malicious_pct")

# ------------------------------------------------------------------
# 1. KPIs
# ------------------------------------------------------------------

st.markdown("### Traffic KPIs")
kpis = get_traffic_kpis()
total = kpis["total_flows"] or 1
mal_pct = 100 * kpis["malicious_flows"] / total

c1, c2, c3 = st.columns(3)
c1.metric("Total Traffic", f"{kpis['total_flows']:,}", "flows analysés")
c2.metric("Malicious Traffic", f"{kpis['malicious_flows']:,}", f"{mal_pct:.1f}%")

c3.metric(
    "Unique Active Sources",
    f"{get_unique_sources():,}",
    "IPs distinctes (toutes captures)"
)


# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 2. Proportion Malicious / Benign par Scénario (100% Empilé)
# ------------------------------------------------------------------

st.markdown("###  Proportion Malicious / Benign par Scénario")

df_ratio = pd.DataFrame([
    {
        "scenario": k,
        "malicious": kpis["scenario_mal"].get(k, 0),
        "benign": v - kpis["scenario_mal"].get(k, 0),
        "total": v,
    }
    for k, v in kpis["scenario_flows"].items()
])

df_ratio["malicious_pct"] = (df_ratio["malicious"] / df_ratio["total"]) * 100
df_ratio["benign_pct"] = (df_ratio["benign"] / df_ratio["total"]) * 100
df_ratio = df_ratio.sort_values("malicious_pct", ascending=False)

if not df_ratio.empty:
    fig_ratio = px.bar(
        df_ratio,
        x="scenario",
        y=["malicious_pct", "benign_pct"],
        title="Proportion Malicious vs Benign par Scénario",
        color_discrete_map={
            "malicious_pct": "#dc2626",
            "benign_pct": "#16a34a",
        },
        labels={"value": "Pourcentage (%)", "variable": "Type"},
    )
    fig_ratio.update_layout(
        barmode="stack",
        yaxis_title="Pourcentage (%)",
        xaxis_tickangle=-45,
    )
    st.plotly_chart(fig_ratio, use_container_width=True)
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 3. Top 10 IPs les plus actives (Vrai Top 10 global)
# ------------------------------------------------------------------

st.markdown("###  Top 10 IPs les plus actives")


top_ips = get_top_ips(top_n=10)

if not top_ips.empty:
    fig_ips = px.bar(
        top_ips,
        x="flows",
        y="ip",
        orientation="h",
        labels={"flows": "Nombre de flux", "ip": "Adresse IP"},
    )
    st.plotly_chart(fig_ips, use_container_width=True)

    st.dataframe(
        top_ips[["scenario", "ip", "flows", "malicious", "malicious_pct", "distinct_dst"]],
        use_container_width=True,
        hide_index=True,
    )
else:
    st.warning("Aucune donnée IP trouvée dans Redis.")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 4. Fenêtres de 5 minutes les plus dangereuses
# ------------------------------------------------------------------

st.markdown("### Fenêtres de 5 minutes les plus dangereuses")


dangerous = get_dangerous_windows(top_n=20)

if not dangerous.empty:
    dangerous["label"] = pd.to_datetime(dangerous["window_start"]).dt.strftime("%d %b %H:%M")
    top10 = dangerous.head(10).copy()

    fig_bar = px.bar(
        top10,
        x="malicious_pct",
        y="label",
        orientation="h",
        title="Top 10 des fenêtres les plus dangereuses (par taux d'attaque)",
        color="malicious_pct",
        color_continuous_scale=["#fbbf24", "#dc2626"],
        labels={"malicious_pct": "Taux d'attaque (%)", "label": "Fenêtre (Date Heure)"},
        text="malicious_pct",
    )
    fig_bar.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
    fig_bar.update_layout(yaxis={"categoryorder": "total ascending"})
    st.plotly_chart(fig_bar, use_container_width=True)

    st.markdown("#### Détail des fenêtres")
    dangerous["Alerte"] = dangerous["alert_generated"].apply(
        lambda x: "🔴 Oui" if x else "🟢 Non"
    )
    st.dataframe(
        dangerous[["scenario", "window_start", "flows", "malicious", "malicious_pct", "Alerte"]],
        use_container_width=True,
        hide_index=True,
    )
else:
    st.warning("Aucune fenêtre de 5 minutes trouvée dans Redis. Avez-vous lancé le consumer ?")
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 5. Volume de Trafic par Scénario
# ------------------------------------------------------------------

st.markdown("###  Volume de Trafic par Scénario")

df_scen = pd.DataFrame([
    {
        "scenario": k,
        "flows": v,
        "malicious": kpis["scenario_mal"].get(k, 0),
        "benign": v - kpis["scenario_mal"].get(k, 0),
    }
    for k, v in kpis["scenario_flows"].items()
]).sort_values("flows", ascending=False)

if not df_scen.empty:
    st.plotly_chart(
        px.bar(df_scen, x="scenario", y="flows", title="Flows totaux par scénario"),
        use_container_width=True,
    )
# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 6. Scenario Filter & Comparison
# ------------------------------------------------------------------

st.markdown("###  Scenario Filter & Comparison")

scenarios = sorted(kpis["scenario_flows"].keys())

selected_list = st.multiselect(
    "Sélectionner des scénarios à comparer",
    scenarios,
    default=[scenarios[0]] if scenarios else [],
)

if selected_list:
    # --- 6a. Courbes de flows superposées ---
   
    all_dfs = []
    for scen in selected_list:
        d = get_scenario_timeline(scen)
        if not d.empty:
            d["scenario"] = scen
            all_dfs.append(d)

    if all_dfs:
        df_all = pd.concat(all_dfs)
        fig_line = px.line(
            df_all, x="minute", y="flows", color="scenario",
            title="Flows par minute — comparaison des scénarios",
        )
        st.plotly_chart(fig_line, use_container_width=True)

      

  