import streamlit as st
import pandas as pd
import numpy as np
import networkx as nx
import plotly.graph_objects as go
from sklearn.ensemble import IsolationForest
from datetime import datetime, timedelta
import random
import hashlib

st.set_page_config(page_title="AI SOC Copilot", layout="wide")
st.title("🛡️ AI SOC Copilot (Demo)")
st.caption("SIEM + Endpoint + Threat Intel | Correlation | Anomaly Detection | LLM-assisted Triage (simulated)")

# -----------------------------
# Synthetic data generation
# -----------------------------
@st.cache_data
def generate_test_data(n_events=600, seed=42):
    random.seed(seed)
    np.random.seed(seed)

    now = datetime.utcnow()
    hosts = [f"host-{i}" for i in range(1, 21)]
    users = [f"user{i}" for i in range(1, 16)]
    ips = [f"10.0.{i}.{j}" for i in range(1, 6) for j in range(1, 20)]
    processes = ["powershell.exe", "cmd.exe", "lsass.exe", "rundll32.exe", "wmic.exe", "python.exe", "svchost.exe"]
    event_types = ["auth_failure", "auth_success", "process_start", "dns_query", "file_write", "network_conn", "privilege_escalation"]

    events = []
    for i in range(n_events):
        ts = now - timedelta(minutes=random.randint(0, 60 * 24))
        event_type = random.choice(event_types)
        host = random.choice(hosts)
        user = random.choice(users)
        src_ip = random.choice(ips)
        dst_ip = random.choice(ips)
        process = random.choice(processes)
        severity = np.clip(np.random.normal(4, 2), 1, 10)

        # Inject anomalies
        if random.random() < 0.08:
            severity = np.clip(np.random.normal(8.5, 1), 7, 10)
            event_type = random.choice(["privilege_escalation", "process_start", "network_conn"])
            process = random.choice(["powershell.exe", "rundll32.exe", "wmic.exe"])

        events.append({
            "event_id": f"evt-{i}",
            "timestamp": ts,
            "source": random.choice(["SIEM", "EDR", "ThreatIntel"]),
            "event_type": event_type,
            "host": host,
            "user": user,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "process": process,
            "severity": float(round(severity, 2)),
            "raw_message": f"{event_type} on {host} by {user} via {process}"
        })

    df = pd.DataFrame(events).sort_values("timestamp").reset_index(drop=True)

    # Threat intel feed (simulated)
    ti_indicators = pd.DataFrame({
        "indicator_type": ["ip", "ip", "domain", "hash", "ip"],
        "indicator_value": [ips[3], ips[17], "malicious-example.com", "44d88612fea8a8f36de82e1278abb02f", ips[41]],
        "confidence": [0.92, 0.88, 0.95, 0.99, 0.76],
        "source_feed": ["Feed-A", "Feed-B", "Feed-C", "Feed-C", "Feed-D"]
    })

    return df, ti_indicators


# -----------------------------
# Streaming simulation
# -----------------------------
if "cursor" not in st.session_state:
    st.session_state.cursor = 0

events_df, ti_df = generate_test_data()

st.sidebar.header("Controls")
batch_size = st.sidebar.slider("Streaming batch size", 10, 100, 30)
if st.sidebar.button("Ingest next batch"):
    st.session_state.cursor = min(len(events_df), st.session_state.cursor + batch_size)
if st.sidebar.button("Reset stream"):
    st.session_state.cursor = 0

current_df = events_df.iloc[:st.session_state.cursor].copy()

st.sidebar.write(f"Ingested events: **{len(current_df)} / {len(events_df)}**")

# -----------------------------
# Core detection logic
# -----------------------------
def add_anomaly_scores(df):
    if df.empty:
        return df
    features = pd.DataFrame({
        "severity": df["severity"],
        "is_priv_esc": (df["event_type"] == "privilege_escalation").astype(int),
        "is_powershell": (df["process"] == "powershell.exe").astype(int),
        "is_rundll32": (df["process"] == "rundll32.exe").astype(int),
    })
    model = IsolationForest(contamination=0.08, random_state=42)
    preds = model.fit_predict(features)
    scores = -model.score_samples(features)
    out = df.copy()
    out["anomaly_label"] = np.where(preds == -1, "anomalous", "normal")
    out["anomaly_score"] = scores
    return out

def correlate_with_threat_intel(df, ti):
    if df.empty:
        return df
    bad_ips = set(ti[ti["indicator_type"] == "ip"]["indicator_value"].tolist())
    out = df.copy()
    out["ti_match"] = out["src_ip"].isin(bad_ips) | out["dst_ip"].isin(bad_ips)
    return out

def map_mitre(event_type, process):
    mapping = {
        "privilege_escalation": ("TA0004", "T1068"),
        "auth_failure": ("TA0006", "T1110"),
        "process_start": ("TA0002", "T1059" if process == "powershell.exe" else "T1204"),
        "network_conn": ("TA0011", "T1071"),
        "dns_query": ("TA0011", "T1071.004"),
        "file_write": ("TA0005", "T1105"),
        "auth_success": ("TA0001", "T1078")
    }
    return mapping.get(event_type, ("TA0000", "T0000"))

def llm_triage_with_citations(row):
    # Simulated LLM response with explicit citations to internal evidence IDs
    evidence = [
        f"[E1] event_id={row['event_id']}",
        f"[E2] raw='{row['raw_message']}'",
        f"[E3] anomaly_score={row['anomaly_score']:.3f}",
        f"[E4] threat_intel_match={row['ti_match']}",
    ]
    verdict = "High priority" if row["ti_match"] or row["anomaly_label"] == "anomalous" else "Medium priority"
    rationale = (
        f"{verdict} incident. Suspicious behavior detected on {row['host']} by {row['user']}. "
        f"Observed {row['event_type']} with process {row['process']}. "
        f"Citations: {', '.join(evidence)}"
    )
    return rationale

def build_attack_timeline(df):
    cols = ["timestamp", "event_id", "host", "user", "event_type", "process", "severity"]
    return df.sort_values("timestamp")[cols]

def build_graph(df):
    G = nx.Graph()
    for _, r in df.iterrows():
        host = f"host:{r['host']}"
        user = f"user:{r['user']}"
        src = f"ip:{r['src_ip']}"
        dst = f"ip:{r['dst_ip']}"
        proc = f"proc:{r['process']}"

        G.add_edge(user, host)
        G.add_edge(host, proc)
        G.add_edge(src, host)
        G.add_edge(host, dst)
    return G

def graph_figure(G):
    if len(G.nodes) == 0:
        return go.Figure()
    pos = nx.spring_layout(G, seed=7, k=0.45)
    edge_x, edge_y = [], []
    for e in G.edges():
        x0, y0 = pos[e[0]]
        x1, y1 = pos[e[1]]
        edge_x += [x0, x1, None]
        edge_y += [y0, y1, None]

    node_x, node_y, texts, colors = [], [], [], []
    for n in G.nodes():
        x, y = pos[n]
        node_x.append(x)
        node_y.append(y)
        texts.append(n)
        if n.startswith("host:"):
            colors.append("orange")
        elif n.startswith("user:"):
            colors.append("lightblue")
        elif n.startswith("ip:"):
            colors.append("lightgreen")
        else:
            colors.append("violet")

    fig = go.Figure()
    fig.add_trace(go.Scatter(x=edge_x, y=edge_y, mode="lines", line=dict(width=0.6), hoverinfo="none"))
    fig.add_trace(go.Scatter(
        x=node_x, y=node_y, mode="markers+text", text=texts, textposition="top center",
        marker=dict(size=10, color=colors, line=dict(width=0.5, color="gray")),
        hoverinfo="text"
    ))
    fig.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=520)
    return fig

def run_policy_engine(row):
    decisions = []
    if row["ti_match"]:
        decisions.append("AUTO-BLOCK-IP")
    if row["event_type"] == "privilege_escalation":
        decisions.append("ISOLATE-HOST")
    if row["anomaly_score"] > 0.65:
        decisions.append("REQUIRE-ANALYST-APPROVAL")
    return decisions or ["MONITOR"]

def secure_sandbox_execute(playbook_name, incident_id):
    digest = hashlib.sha256(f"{playbook_name}:{incident_id}".encode()).hexdigest()[:12]
    return f"Sandbox execution OK | playbook={playbook_name} | incident={incident_id} | receipt={digest}"


# Pipeline
if not current_df.empty:
    scored_df = add_anomaly_scores(current_df)
    enriched_df = correlate_with_threat_intel(scored_df, ti_df)
    enriched_df[["mitre_tactic", "mitre_technique"]] = enriched_df.apply(
        lambda r: pd.Series(map_mitre(r["event_type"], r["process"])), axis=1
    )
else:
    enriched_df = current_df.copy()

# -----------------------------
# Layout
# -----------------------------
tab1, tab2, tab3, tab4 = st.tabs([
    "SOC Overview", "Correlation Graph", "Incident Triage", "SOAR & Policy"
])

with tab1:
    st.subheader("Streaming Ingestion + Detection")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Events Ingested", len(enriched_df))
    c2.metric("Anomalies", int((enriched_df["anomaly_label"] == "anomalous").sum()) if not enriched_df.empty else 0)
    c3.metric("Threat Intel Matches", int(enriched_df["ti_match"].sum()) if not enriched_df.empty else 0)
    c4.metric("Unique Hosts", enriched_df["host"].nunique() if not enriched_df.empty else 0)

    if not enriched_df.empty:
        timeline = enriched_df.set_index("timestamp").resample("1H").size().rename("count").reset_index()
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=timeline["timestamp"], y=timeline["count"], mode="lines+markers", name="events/hour"))
        fig.update_layout(height=320, margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(
            enriched_df.sort_values("timestamp", ascending=False).head(30),
            use_container_width=True
        )
    else:
        st.info("Click **Ingest next batch** from the sidebar to simulate streaming events.")

with tab2:
    st.subheader("Graph-Based Correlation")
    if not enriched_df.empty:
        suspicious = enriched_df[(enriched_df["anomaly_label"] == "anomalous") | (enriched_df["ti_match"])]
        G = build_graph(suspicious.tail(120))
        st.plotly_chart(graph_figure(G), use_container_width=True)
        st.caption("Nodes: users, hosts, IPs, processes. Edges represent observed relationships.")
    else:
        st.info("No graph yet. Ingest data first.")

with tab3:
    st.subheader("LLM-Assisted Incident Triage (with citations)")
    if not enriched_df.empty:
        incidents = enriched_df[(enriched_df["anomaly_label"] == "anomalous") | (enriched_df["ti_match"])].copy()
        incidents = incidents.sort_values(["ti_match", "anomaly_score", "severity"], ascending=False)

        if incidents.empty:
            st.success("No high-risk incidents in current window.")
        else:
            selected = incidents.head(20).copy()
            selected["triage_summary"] = selected.apply(llm_triage_with_citations, axis=1)
            selected["timeline_rank"] = range(1, len(selected) + 1)

            show_cols = [
                "event_id", "timestamp", "host", "user", "event_type", "process",
                "severity", "anomaly_score", "ti_match", "mitre_tactic", "mitre_technique", "triage_summary"
            ]
            st.dataframe(selected[show_cols], use_container_width=True)

            st.markdown("### Attack Timeline Reconstruction")
            st.dataframe(build_attack_timeline(selected), use_container_width=True)
    else:
        st.info("Ingest events to generate triage output.")

with tab4:
    st.subheader("SOAR Playbooks + Approval Workflow + Policy Engine")
    if not enriched_df.empty:
        incidents = enriched_df[(enriched_df["anomaly_label"] == "anomalous") | (enriched_df["ti_match"])].copy()
        incidents = incidents.sort_values("anomaly_score", ascending=False).head(15)

        if incidents.empty:
            st.info("No incidents requiring playbook action.")
        else:
            for _, row in incidents.iterrows():
                with st.expander(f"Incident {row['event_id']} | {row['event_type']} | host={row['host']}"):
                    decisions = run_policy_engine(row)
                    st.write("**Policy decisions:**", decisions)

                    playbook = st.selectbox(
                        f"Select playbook for {row['event_id']}",
                        ["Contain Host", "Block IOC", "Disable User", "Collect Forensics"],
                        key=f"pb_{row['event_id']}"
                    )

                    approved = st.checkbox(
                        "Analyst approval granted",
                        key=f"appr_{row['event_id']}"
                    )

                    if st.button(f"Run in secure sandbox: {row['event_id']}", key=f"run_{row['event_id']}"):
                        if approved:
                            result = secure_sandbox_execute(playbook, row["event_id"])
                            st.success(result)
                        else:
                            st.warning("Approval required before execution.")
    else:
        st.info("Ingest events to activate SOAR and policy workflow.")

st.markdown("---")
st.caption("Demo note: LLM triage, TI feeds, and sandbox execution are simulated for local testing without API keys.")