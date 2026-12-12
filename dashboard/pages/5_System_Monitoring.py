import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(page_title="IoT Sentinel — System Monitoring", layout="wide")
st.title("System Monitoring")
st.caption("Monitoring du modèle de Machine Learning et de l'infrastructure")

# Chemins (depuis dashboard/pages/, on remonte de 2 niveaux pour atteindre iot-sentinel/)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
METADATA_FILE = PROJECT_ROOT / "ml" / "models" / "model_metadata.json"

# ------------------------------------------------------------------
# Chargement des métadonnées du modèle
# ------------------------------------------------------------------

@st.cache_data(ttl=300)
def load_model_metadata():
    if not METADATA_FILE.exists():
        return None
    return json.loads(METADATA_FILE.read_text())

meta = load_model_metadata()

if meta is None:
    st.warning(
        f"model_metadata.json introuvable à l'emplacement : {METADATA_FILE}. "
        "Vérifie que le fichier est bien dans `ml/models/`."
    )
    st.stop()

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 1. Model KPIs
# ------------------------------------------------------------------

st.markdown("###  Model Performance ")

metrics = meta["metrics_test_scenarios"]

c1, c2, c3, c4 = st.columns(4)
c1.metric("ROC-AUC", f"{metrics['roc_auc']:.3f}")
c2.metric("F1-Score (Malicious)", f"{metrics['malicious_f1']:.3f}")
c3.metric("Precision (Malicious)", f"{metrics['malicious_precision']:.3f}")
c4.metric("Recall (Malicious)", f"{metrics['malicious_recall']:.3f}")

st.markdown("##### Détail des métriques")
metrics_df = pd.DataFrame({
    "Metric": [
        "Accuracy",
        "Macro F1",
        "Malicious F1",
        "Benign F1",
        "PR-AUC Malicious",
        "PR-AUC Benign",
    ],
    "Sample": [
        metrics["accuracy"],
        metrics["macro_f1"],
        metrics["malicious_f1"],
        metrics["benign_f1"],
        metrics["pr_auc_malicious"],
        metrics["pr_auc_benign"],
    ],
    "Weighted (Réel)": [
        metrics["w_accuracy"],
        metrics["w_macro_f1"],
        metrics["w_malicious_f1"],
        metrics["w_benign_f1"],
        metrics["pr_auc_malicious"],
        metrics["pr_auc_benign"],
    ],
})
st.dataframe(metrics_df, use_container_width=True, hide_index=True)

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 2. Confusion Matrix (reconstruite)
# ------------------------------------------------------------------

st.markdown("###  Matrice de Confusion")

precision_benign = metrics["benign_precision"]
recall_benign = metrics["benign_recall"]
precision_mal = metrics["malicious_precision"]
recall_mal = metrics["malicious_recall"]

total = 1000
n_benign = int(total * 0.297)
n_mal = total - n_benign

tp_benign = n_benign * recall_benign
fn_benign = n_benign - tp_benign
fp_benign = fn_benign
tn_benign = n_benign - fp_benign

tp_mal = n_mal * recall_mal
fn_mal = n_mal - tp_mal
fp_mal = n_benign * (1 - precision_benign)
tn_mal = n_mal - fp_mal

cm = pd.DataFrame(
    [[tp_benign, fn_benign], [fp_mal, tp_mal]],
    index=["Actual Benign", "Actual Malicious"],
    columns=["Predicted Benign", "Predicted Malicious"],
)

fig_cm = go.Figure(data=go.Heatmap(
    z=cm.values,
    x=cm.columns,
    y=cm.index,
    text=cm.round(0).astype(int).values,
    texttemplate="%{text}",
    colorscale="Blues",
))
fig_cm.update_layout(title="Matrice de Confusion (proportionnelle)", height=400)
st.plotly_chart(fig_cm, use_container_width=True)

st.caption(
    "Cette matrice est reconstruite à partir des métriques de test. "
    "Elle montre que le modèle détecte très bien les malveillants (rappel 99.9%), "
    "mais génère quelques faux positifs (precision benign 99.4% → 0.6% de faux positifs)."
)

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 3. Features du Modèle
# ------------------------------------------------------------------

st.markdown("### 3Features du Modèle")

features_num = meta["numeric_features"]
features_cat = meta["categorical_features"]

col1, col2 = st.columns(2)
with col1:
    st.markdown("##### Features Numériques")
    st.write(features_num)

with col2:
    st.markdown("##### Features Catégorielles")
    st.write(features_cat)

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 4. Training Metadata
# ------------------------------------------------------------------

st.markdown("###  Training Metadata")

col_meta1, col_meta2 = st.columns(2)

with col_meta1:
    st.markdown(f"""
    - **Task** : {meta['task']}
    - **Trained at** : {meta['trained_at']}
    - **Scikit-learn** : {meta['sklearn_version']}
    - **Train rows** : {meta['train_rows']:,}
    - **Model size** : {meta['model_file_mb']} MB
    """)

with col_meta2:
    st.markdown(f"""
    - **Training data** : {meta['training_data']}
    - **Train scenarios** : {len(meta['train_scenarios'])}
    - **Test scenarios** : {len(meta['test_scenarios'])}
    - **Random Forest params** : n_estimators={meta['random_forest_params']['n_estimators']}, max_depth={meta['random_forest_params']['max_depth']}
    """)

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 5. Model Health
# ------------------------------------------------------------------

st.markdown("### Model Health")

st.info(
    f"Le modèle a été entraîné sur **{meta['train_rows']:,} lignes** "
    f"et testé sur **{len(meta['test_scenarios'])} scénarios non vus**. "
    f"Il détecte **{metrics['malicious_recall']:.1%} des attaques** "
    f"avec une précision de **{metrics['malicious_precision']:.1%}**."
)

# --- LIGNE À AJOUTER ---
st.divider()
# 
# ------------------------------------------------------------------
# 6. Scenario Breakdown
# ------------------------------------------------------------------

st.markdown("###  Scénarios d'entraînement et de test")

col_train, col_test = st.columns(2)
with col_train:
    st.markdown(f"**{len(meta['train_scenarios'])} scénarios d'entraînement**")
    st.write(meta["train_scenarios"])

with col_test:
    st.markdown(f"**{len(meta['test_scenarios'])} scénarios de test**")
    st.write(meta["test_scenarios"])