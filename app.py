import streamlit as st
from detector import analyze_url

st.set_page_config(page_title="Phishing URL Detector", page_icon="🎣")
st.title("🎣 Phishing URL Detector")
st.caption("Heuristic analysis. The URL is never opened or visited.")

url = st.text_input("Paste a URL to analyze")
if st.button("Analyze") and url:
    r = analyze_url(url)
    st.progress(r["risk_score"] / 100)
    if r["verdict"] == "Likely Phishing":
        st.error(f"{r['verdict']} (risk {r['risk_score']}/100)")
    elif r["verdict"] == "Suspicious":
        st.warning(f"{r['verdict']} (risk {r['risk_score']}/100)")
    else:
        st.success(f"{r['verdict']} (risk {r['risk_score']}/100)")
    st.markdown("**Why:**")
    for reason in r["reasons"]:
        st.write("•", reason)
