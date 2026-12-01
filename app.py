"""STEP 10 - deployment demo.  streamlit run app.py
Tabs: Results | Mitigation replay | Incident report (local Llama via Ollama)."""
import json, pickle
import numpy as np, pandas as pd, streamlit as st
from config import ART, OUT, INSTITUTIONS, MITIGATION, WHITELIST
from s6_mitigation import replay

st.set_page_config(page_title="Federated Campus IDS", layout="wide")
st.title("Privacy-preserving collaborative threat detection for educational institutions")
st.caption("Federated XGBoost-style IDS + Secure Aggregation + Multi-Agent RAG (local Llama). Simulation on CICIDS2017.")


@st.cache_resource
def load_model():
    return pickle.load(open(ART / "global_model.pkl", "rb"))


@st.cache_resource
def load_kb():
    from rag.kb import KnowledgeBase
    return KnowledgeBase.load()


@st.cache_data
def load_test():
    d = np.load(ART / "test.npz")
    return {k: d[k] for k in d.files}


tab1, tab2, tab3, tab4 = st.tabs(["Results", "Mitigation replay", "Incident report", "Test the model"])

with tab1:
    try:
        st.dataframe(pd.read_csv(OUT / "table_model_comparison.csv", index_col=0).style.format("{:.4f}"), use_container_width=True)
        c1, c2 = st.columns(2)
        c1.image(str(OUT / "fig_per_class_recall.png")); c2.image(str(OUT / "fig_convergence.png"))
        c1.image(str(OUT / "fig_confusion_matrix.png")); c2.image(str(OUT / "partition_heatmap.png"))
        st.text(open(OUT / "secagg_summary.txt").read())
    except FileNotFoundError:
        st.info("Run steps s1 - s5 first.")

with tab2:
    model, te = load_model(), load_test()
    classes = model.classes
    c = st.columns(3)
    thr = c[0].slider("Confidence threshold", 0.5, 0.99, MITIGATION["conf_thr"], 0.01)
    rep = c[1].slider("Detections before block", 1, 10, MITIGATION["repeat"])
    dur = c[2].select_slider("Block duration (s)", [60, 300, 600, 1800, 3600], MITIGATION["duration"])
    if st.button("Replay test traffic"):
        proba = model.predict_proba(te["Xb"]); pred, conf = proba.argmax(1), proba.max(1)
        ts = te["ts"]
        if np.isnan(ts).all(): order, t, d = np.arange(len(pred)), np.arange(len(pred), dtype=float), dur / 60
        else: order, t, d = np.argsort(np.nan_to_num(ts, nan=np.inf), kind="stable"), ts - np.nanmin(ts), dur
        m, inc = replay(order, te["src"], te["inst"], te["y"], pred, conf, t, dict(conf_thr=thr, repeat=rep, duration=d, window=MITIGATION.get("window", float("inf"))), WHITELIST)
        a, b, c3 = st.columns(3)
        a.metric("Attack flows dropped", f"{m['attack_dropped_pct']:.1f}%"); b.metric("Benign flows wrongly dropped", f"{m['benign_dropped_pct']:.2f}%")
        c3.metric("Wrongly blocked sources", m["wrongly_blocked_sources"])
        df = pd.DataFrame(inc)
        if len(df):
            df["institution"] = [INSTITUTIONS[i] for i in df.pop("institution_id")]; df["predicted_class"] = [classes[i] for i in df["predicted_class"]]
            st.dataframe(df, use_container_width=True)
        st.caption("Replay of labelled flows: no real firewall is touched. Spoofed IPs / shared NAT can cause wrongly blocked hosts in practice.")

with tab3:
    st.write("Select an incident created by the replay (artifacts/incidents.json) or enter an alert manually.")
    try:
        incs = json.load(open(ART / "incidents.json"))
    except FileNotFoundError:
        incs = []
    pick = st.selectbox("Incident", range(len(incs)), format_func=lambda i: f"{incs[i]['institution']} | {incs[i]['predicted_class']} | {incs[i]['src_ip']}") if incs else None
    alert = dict(incs[pick]) if pick is not None else {}
    c = st.columns(4)
    alert["institution"] = c[0].selectbox("Institution", INSTITUTIONS, index=INSTITUTIONS.index(alert["institution"]) if alert else 0)
    atk = [x for x in load_model().classes if x != "BENIGN"]
    alert["predicted_class"] = c[1].selectbox("Attack", atk, index=atk.index(alert["predicted_class"]) if alert.get("predicted_class") in atk else 0)
    alert["src_ip"] = c[2].text_input("Source IP", alert.get("src_ip", "172.16.0.1"))
    alert["confidence"] = c[3].number_input("Confidence", 0.0, 1.0, float(alert.get("confidence") or 0.95))
    fast = st.checkbox("Fast mode (rule-based attack-analysis agent, fewer LLM calls)", True)
    if st.button("Generate incident report"):
        from rag.agents import Pipeline
        with st.spinner("Local Llama is writing the report (can take 1-3 minutes on CPU)..."):
            try:
                r = Pipeline(load_kb(), load_model().classes, use_llm_for_analysis=not fast).generate(alert)
            except Exception as e:
                st.error(f"Could not reach the local LLM ({e}). Start Ollama and pull the model: `ollama pull llama3:8b`")
                st.stop()
        if r["status"] == "rejected":
            st.error("Alert rejected by input validation: " + ", ".join(r["errors"]))
        else:
            rp = r["report"]
            st.subheader(f"{rp['attack_type']} - {rp['institution']}  ({r['status']})")
            st.write(rp["summary"]); st.markdown(f"**Impact:** {rp['impact']}"); st.markdown("**MITRE:** " + ", ".join(rp["mitre_techniques"]))
            for d in rp.get("technique_details", []):
                st.markdown(f"- **{d['id']} {d['name']}** (MITRE ATT&CK): {d['description']}")
            st.markdown("**Response steps (from the institution's own policy):**\n" + "\n".join(f"{i + 1}. {s}" for i, s in enumerate(rp["response_steps"])))
            st.markdown(f"**Escalation:** {rp.get('escalation', '')}")
            with st.expander("Checks, sources and cost"):
                st.json({"checks": r["checks"], "sources": r["sources"], "stats": r["stats"], "dropped_chunks": r["dropped_chunks"]})

with tab4:
    from predict_utils import representative_values, predict_frame
    model, te = load_model(), load_test()
    classes, feats, edges = model.classes, model.features, model.edges
    mode = st.radio("What do you want to test?", ["Random test flow", "What-if: edit features", "Upload a CSV of flows"], horizontal=True)

    if mode != "Upload a CSV of flows":
        c1, c2 = st.columns([3, 1])
        want = c1.selectbox("True class of the flow to draw", ["Any"] + list(classes))
        if c2.button("Draw a random flow") or "flow_idx" not in st.session_state:
            pool = np.arange(len(te["y"])) if want == "Any" else np.where(te["y"] == classes.index(want))[0]
            st.session_state["flow_idx"] = int(np.random.default_rng().choice(pool))
        i = st.session_state["flow_idx"]
        pick = st.number_input("Specific test-flow number (-1 = use the drawn flow)", min_value=-1, max_value=len(te["y"]) - 1, value=-1, step=1)
        if pick >= 0:
            i = int(pick)
        true = classes[int(te["y"][i])]
        vals = representative_values(te["Xb"][i], edges)

        if mode == "Random test flow":
            proba = model.predict_proba(te["Xb"][i:i + 1])[0]
            pred = classes[int(proba.argmax())]
            a, b, c = st.columns(3)
            a.metric("True class", true)
            b.metric("Predicted class", pred)
            c.metric("Confidence", f"{proba.max():.3f}")
            (st.success if pred == true else st.error)(f"{'Correct' if pred == true else 'Wrong'}: true = {true}, predicted = {pred}")
            st.caption(f"Source IP {te['src'][i]} | simulated institution {INSTITUTIONS[int(te['inst'][i])]} | this flow was never used for training")
            st.bar_chart(pd.DataFrame({"probability": proba}, index=classes))
            st.dataframe(pd.DataFrame({"feature": feats, "value (approx.)": vals}), use_container_width=True)
        else:
            st.caption("Starts from the drawn flow. Change any value and the prediction updates. Values are approximate (bin boundaries).")
            cols, new = st.columns(4), []
            for j, f in enumerate(feats):
                new.append(cols[j % 4].number_input(f, value=float(vals[j]), key=f"f_{i}_{j}", format="%.4f"))
            p2 = model.predict_proba_raw(np.array([new]))[0]
            st.success(f"Prediction: {classes[int(p2.argmax())]} (confidence {p2.max():.3f})  |  true class of the original flow: {true}")
            st.bar_chart(pd.DataFrame({"probability": p2}, index=classes))

    else:
        st.write("Upload a CSV with these columns (extra columns are ignored, spaces in names are fine):")
        st.code(", ".join(feats))
        st.caption("Tip: a slice of an original CICIDS2017 CSV works directly. Rows with NaN/inf in these columns are skipped; at most 50,000 rows are read.")
        up = st.file_uploader("CSV file", type="csv")
        if up is not None:
            df = pd.read_csv(up, encoding="latin1", low_memory=False, skipinitialspace=True, nrows=50000)
            try:
                out, proba, skipped = predict_frame(model, df)
            except ValueError as e:
                st.error(str(e))
            else:
                st.write(f"{len(out)} flows predicted" + (f" ({skipped} rows skipped: NaN/inf)" if skipped else ""))
                st.bar_chart(out["predicted_class"].value_counts())
                if "Label" in out.columns:
                    from s1_preprocess import map_label
                    true = out["Label"].map(map_label)
                    m = true.notna()
                    if m.any():
                        st.metric("Accuracy vs the Label column", f"{(true[m] == out.loc[m, 'predicted_class']).mean():.4f}")
                        st.dataframe(pd.crosstab(true[m].rename("true"), out.loc[m, "predicted_class"].rename("predicted")), use_container_width=True)
                show = [c for c in ("Flow ID", "Source IP", "Label") if c in out.columns] + ["predicted_class", "confidence"]
                st.dataframe(out[show].head(500), use_container_width=True)
                st.download_button("Download predictions (CSV)", out[show].to_csv(index=False), "predictions.csv")
