"""UAE Company Social Presence Checker - desktop app (runs locally in your browser)."""
import io
import json
import os
import sys

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(__file__))
from core import Searcher, analyze_company  # noqa: E402
from report import to_html, to_excel  # noqa: E402

st.set_page_config(page_title="UAE Company Checker", page_icon="🔎", layout="wide")

CONFIG = os.path.join(os.path.expanduser("~"), ".uae_company_checker.json")


def load_cfg():
    try:
        with open(CONFIG) as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg):
    try:
        with open(CONFIG, "w") as f:
            json.dump(cfg, f)
    except Exception:
        pass


ON_CLOUD = os.path.exists("/mount/src")  # Streamlit Community Cloud
cfg = {} if ON_CLOUD else load_cfg()


def secret(name):
    try:
        return st.secrets.get(name, "") or os.getenv(name, "")
    except Exception:
        return os.getenv(name, "")

# ---------------- Sidebar ----------------
with st.sidebar:
    st.header("Settings")
    st.caption("Works free out of the box. API keys are optional and give more reliable search results.")
    serp = st.text_input("SerpAPI key (optional)", value=cfg.get("serpapi", ""), type="password")
    brave = st.text_input("Brave Search API key (optional)", value=cfg.get("brave", ""), type="password")
    smtp = st.checkbox("Try mailbox-level email check (SMTP)", value=cfg.get("smtp", False),
                       help="Asks the mail server whether the mailbox exists. Often blocked on "
                            "office/home networks (port 25) – the result will then show 'unknown'.")
    serp = serp or secret("SERPAPI_KEY")
    brave = brave or secret("BRAVE_API_KEY")
    if not ON_CLOUD and st.button("Save settings"):
        save_cfg({"serpapi": serp, "brave": brave, "smtp": smtp})
        st.success("Saved")
    st.divider()
    st.markdown("**Score guide**\n\n9–10 Excellent · 7–8 Good/Strong · 5–6 Average/Fair · 3–4 Weak/Poor · 1–2 Very poor")


def color(score):
    return "#1a7f37" if score >= 7 else "#bf8700" if score >= 5 else "#cf222e"


def render(rep, key="s"):
    sc = rep["score"]
    c1, c2 = st.columns([1, 3])
    with c1:
        st.markdown(f"""<div style="text-align:center;padding:18px;border-radius:14px;
            background:{color(sc['score'])}15;border:2px solid {color(sc['score'])}">
            <div style="font-size:14px;color:#555">Social Presence Score</div>
            <div style="font-size:56px;font-weight:700;color:{color(sc['score'])}">{sc['score']}/10</div>
            <div style="font-size:18px;font-weight:600">{sc['verdict']}</div></div>""",
                    unsafe_allow_html=True)
    with c2:
        bd = pd.DataFrame([{"Area": k, "Points": v[0], "Max": v[1]} for k, v in sc["breakdown"].items()])
        st.dataframe(bd, hide_index=True, width="stretch")
        if sc["positives"]:
            st.success("✅ " + " · ".join(sc["positives"]))
        for f in sc["red_flags"]:
            st.warning("⚠️ " + f)

    w = rep["website"]
    st.subheader("🌐 Website & domain")
    if w.get("domain"):
        st.table(pd.DataFrame([
            ("Website", w.get("website_url")),
            ("Domain", w.get("domain")),
            ("Domain created", f"{w.get('domain_created') or 'Unknown'}  ({w.get('domain_created_source') or '-'})"),
            ("Domain age", f"{w.get('domain_age_years')} years" if w.get("domain_age_years") is not None else "Unknown"),
            ("First archived (Wayback)", w.get("wayback_first_seen") or "-"),
            ("Registrar", w.get("registrar") or "-"),
            ("Website reachable", "Yes" if w.get("reachable") else "No"),
            ("HTTPS certificate", f"Valid – {w['ssl'].get('issuer')}" if w.get("ssl", {}).get("valid") else "Not valid"),
            ("Mail server (MX)", ", ".join(w.get("dns", {}).get("mx", [])[:2]) or "None"),
            ("SPF / DMARC", f"{'Yes' if w.get('dns', {}).get('spf') else 'No'} / {'Yes' if w.get('dns', {}).get('dmarc') else 'No'}"),
            ("UAE phone on site", ", ".join(w.get("uae_phones", [])) or "Not found"),
            ("UAE locations mentioned", ", ".join(w.get("uae_mentions", [])) or "Not found"),
        ], columns=["Check", "Result"]).astype(str))
    else:
        st.error("No official website found. Try entering the website manually.")

    st.subheader("📱 Social media")
    rows = []
    for plat, e in rep["social"].items():
        if e.get("found"):
            details = []
            for k in ("followers", "likes", "employees_on_linkedin", "company_size", "founded",
                      "industry", "headquarters"):
                if e.get(k):
                    details.append(f"{k.replace('_', ' ')}: {e[k]:,}" if isinstance(e[k], int) and k != "founded"
                                   else f"{k.replace('_', ' ')}: {e[k]}")
            rows.append({"Platform": plat, "Found": "✅", "Profile": e.get("url"),
                         "Linked from website": "Yes" if e.get("linked_from_website") else "No",
                         "First seen online": e.get("first_seen") or "-",
                         "Details": " · ".join(details) or "-"})
        else:
            rows.append({"Platform": plat, "Found": "❌", "Profile": "-", "Linked from website": "-",
                         "First seen online": "-", "Details": "-"})
    st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch",
                 column_config={"Profile": st.column_config.LinkColumn()})
    st.caption("LinkedIn and Facebook do not publish exact page-creation dates. 'First seen online' is the "
               "earliest public web-archive capture of the page – a reliable lower bound on its age.")

    st.subheader("📒 Directory listings")
    if rep["directories"]:
        st.dataframe(pd.DataFrame(rep["directories"]), hide_index=True, width="stretch",
                     column_config={"url": st.column_config.LinkColumn()})
    else:
        st.info("Not found in the UAE/business directories checked.")
    if rep.get("press_mentions"):
        st.markdown("**Press mentions:** " + " · ".join(f"[{m['title'][:60]}]({m['url']})" for m in rep["press_mentions"]))

    st.subheader(f"✉️ Email validation ({rep.get('emails_source', '')})")
    if rep["emails"]:
        st.dataframe(pd.DataFrame(rep["emails"])[["email", "verdict", "type", "mx_ok",
                                                  "matches_company_domain", "smtp"]],
                     hide_index=True, width="stretch")
    else:
        st.info("No email addresses to check. Enter some in the form to validate them.")

    c1, c2, c3 = st.columns(3)
    safe = "".join(ch for ch in rep["company"] if ch.isalnum() or ch in " -_").strip().replace(" ", "_")
    c1.download_button("⬇️ HTML report", to_html([rep]), f"{safe}_report.html", "text/html", key=key+"h")
    c2.download_button("⬇️ Excel report", to_excel([rep]), f"{safe}_report.xlsx", key=key+"x")
    c3.download_button("⬇️ Raw data (JSON)", json.dumps(rep, indent=2, default=str), f"{safe}.json", key=key+"j")
    if rep.get("search_errors") and not any(rep["social"][p].get("found") for p in rep["social"]):
        with st.expander("Search diagnostics"):
            st.write(rep["search_errors"])


st.title("🔎 UAE Company Social Presence Checker")
st.caption("Checks a UAE company's website, domain age, LinkedIn, Facebook, Instagram, X, YouTube, "
           "TikTok, business directories and email validity – then scores its social presence 1–10.")

tab1, tab2 = st.tabs(["Single company", "Batch (many companies)"])

with tab1:
    with st.form("single"):
        name = st.text_input("Company name *", placeholder="e.g. Appro Onboarding Solutions")
        c1, c2 = st.columns(2)
        site = c1.text_input("Website (optional – improves accuracy)", placeholder="e.g. appro.ae")
        em = c2.text_input("Email addresses to validate (optional, comma-separated)",
                           placeholder="info@company.ae, sales@company.ae")
        go = st.form_submit_button("Analyze company", type="primary")
    if go and name.strip():
        bar = st.progress(0.0, "Starting…")
        rep = analyze_company(name.strip(), site.strip(), [e.strip() for e in em.split(",")],
                              Searcher(serp, brave), smtp,
                              progress=lambda m, f: bar.progress(min(f, 1.0), m))
        bar.empty()
        st.session_state["last"] = rep
    if "last" in st.session_state:
        render(st.session_state["last"])

with tab2:
    st.markdown("Upload an Excel/CSV with a **Company** column (optional **Website** and **Email** columns).")
    tmpl = pd.DataFrame({"Company": ["Example Trading LLC"], "Website": ["example.ae"],
                         "Email": ["info@example.ae"]})
    buf = io.BytesIO()
    tmpl.to_excel(buf, index=False)
    st.download_button("Download template", buf.getvalue(), "companies_template.xlsx")
    up = st.file_uploader("Upload list", type=["xlsx", "csv"])
    if up and st.button("Run batch analysis", type="primary"):
        df = pd.read_csv(up) if up.name.endswith(".csv") else pd.read_excel(up)
        df.columns = [c.strip().title() for c in df.columns]
        reports, bar = [], st.progress(0.0)
        for i, row in df.iterrows():
            comp = str(row.get("Company", "")).strip()
            if not comp or comp == "nan":
                continue
            bar.progress(i / len(df), f"{i+1}/{len(df)}: {comp}")
            ws = str(row.get("Website", "") or "").replace("nan", "")
            ems = str(row.get("Email", "") or "").replace("nan", "")
            reports.append(analyze_company(comp, ws, ems.split(","), Searcher(serp, brave), smtp))
        bar.empty()
        st.session_state["batch"] = reports
    if st.session_state.get("batch"):
        reps = st.session_state["batch"]
        st.dataframe(pd.DataFrame([{
            "Company": r["company"], "Score": r["score"]["score"], "Verdict": r["score"]["verdict"],
            "Website": r["website"].get("domain"), "Domain age (yrs)": r["website"].get("domain_age_years"),
            "LinkedIn": "✅" if r["social"]["LinkedIn"].get("found") else "❌",
            "Facebook": "✅" if r["social"]["Facebook"].get("found") else "❌",
            "Directories": len(r["directories"]),
            "Red flags": len(r["score"]["red_flags"])} for r in reps]),
            hide_index=True, width="stretch")
        c1, c2 = st.columns(2)
        c1.download_button("⬇️ Excel report (all)", to_excel(reps), "batch_report.xlsx")
        c2.download_button("⬇️ HTML report (all)", to_html(reps), "batch_report.html", "text/html")
        pick = st.selectbox("View details for", [r["company"] for r in reps])
        render(next(r for r in reps if r["company"] == pick), key="b")
