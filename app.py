import streamlit as st
import plotly.graph_objects as go

st.set_page_config(
    page_title="AI Phishing Detection System",
    page_icon="🛡️",
    layout="wide"
)

from src.hybrid import assess_hybrid

st.title("🛡️ AI Phishing Detection System")

st.caption(
    "Hybrid Machine Learning and "
    "Cybersecurity Threat Analysis"
)

with st.sidebar:
    st.header("System Information")

    st.write("**Version:** 1.0 Prototype")
    st.write("**Developer:** Wade Brooks")
    st.write("**Model:** Logistic Regression")
    st.write("**Feature Extraction:** TF-IDF")
    st.write("**Training Records:** 14,016")
    st.write("**Test Records:** 3,505")

    st.metric("Baseline ML Accuracy", "98.17%")

    st.caption(
        "Measured on a held-out dataset. "
        "Not guaranteed real-world accuracy."
    )

    st.divider()

    st.subheader("Detection Capabilities")
    st.write("✓ Machine learning classification")
    st.write("✓ Suspicious language detection")
    st.write("✓ Sender domain analysis")
    st.write("✓ URL security analysis")
    st.write("✓ Gift card fraud detection")
    st.write("✓ Hybrid threat assessment")

st.info(
    "Enter a suspicious email below. "
    "Do not include passwords or sensitive information."
)

with st.form("email_analysis"):
    col1, col2 = st.columns(2)

    with col1:
        sender = st.text_input(
            "Sender Email Address",
            placeholder="sender@example.com",
            max_chars=320
        )

    with col2:
        reply_to = st.text_input(
            "Reply-To Address",
            placeholder="reply@example.com",
            max_chars=320
        )

    email_text = st.text_area(
        "Email Content",
        height=250,
        max_chars=100000,
        placeholder="Paste the email content here..."
    )

    submitted = st.form_submit_button(
        "Analyze Email",
        type="primary",
        width="stretch"
    )

if submitted:
    if not email_text.strip():
        st.warning("Please enter email content.")

    else:
        try:
            with st.spinner("Analyzing email..."):
                result = assess_hybrid(
                    email_text=email_text,
                    sender=sender,
                    reply_to=reply_to
                )

            st.divider()
            st.header("Threat Assessment")

            risk = result["risk_level"]
            score = result["hybrid_risk_score"]

            if risk == "High":
                st.error("HIGH RISK — Potential Threat")
                color = "#dc3545"
            elif risk == "Medium":
                st.warning("MEDIUM RISK — Review Required")
                color = "#e5a000"
            else:
                st.success("LOW RISK — Remain Cautious")
                color = "#28a745"

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Hybrid Risk Score",
                f"{score:.2f}/100"
            )

            col2.metric(
                "ML Phishing Probability",
                f"{result['ml_risk_score']:.2f}%"
            )

            col3.metric(
                "Rule-Based Risk Score",
                f"{result['rule_risk_score']}/100"
            )

            fig = go.Figure(go.Indicator(
                mode="gauge",
                value=score,
                title={"text": "Hybrid Evidence Score"},
                gauge={
                    "axis": {"range": [0, 100]},
                    "bar": {"color": color}
                }
            ))

            fig.update_layout(
                height=350,
                annotations=[dict(
                    text=f"{score:.1f}",
                    x=0.5,
                    y=0.20,
                    xref="paper",
                    yref="paper",
                    showarrow=False,
                    font=dict(size=48)
                )],
                margin=dict(l=30, r=30, t=60, b=20)
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )

            st.caption(
                "The hybrid score is heuristic. "
                "Risk classification also considers "
                "the type and strength of evidence."
            )

            st.subheader("Detected Threat Indicators")

            if result["indicators"]:
                for indicator in result["indicators"]:
                    st.warning(indicator)
            else:
                st.write(
                    "No explicit rule-based indicators "
                    "were detected."
                )

            st.subheader("Recommended Action")
            st.info(result["recommendation"])

            with st.expander("Machine Learning Analysis"):
                st.json(result["machine_learning"])

            with st.expander("Sender Security Analysis"):
                st.json(result["sender_analysis"])

            with st.expander("URL Security Analysis"):
                st.json(result["url_analysis"])

            with st.expander("Complete Security Report"):
                st.json(result)

        except Exception:
            st.error(
                "Analysis failed. Check the local "
                "model and application configuration."
            )

st.divider()

st.caption(
    "Developed by Wade Brooks | "
    "Cybersecurity & Artificial Intelligence"
)

st.caption(
    "Educational security prototype. "
    "A low-risk result does not guarantee email safety. "
    "Always independently verify suspicious requests."
)
