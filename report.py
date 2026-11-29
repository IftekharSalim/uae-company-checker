"""Excel and HTML report builders."""
import html
import io

import pandas as pd


def _summary_row(r):
    w, s = r["website"], r["score"]
    li = r["social"].get("LinkedIn", {})
    return {
        "Company": r["company"], "Score (1-10)": s["score"], "Verdict": s["verdict"],
        "Website": w.get("website_url"), "Domain": w.get("domain"),
        "Domain created": w.get("domain_created"), "Domain age (yrs)": w.get("domain_age_years"),
        "Website reachable": w.get("reachable"),
        "LinkedIn": li.get("url"), "LinkedIn followers": li.get("followers"),
        "LinkedIn employees": li.get("employees_on_linkedin") or li.get("company_size"),
        "LinkedIn first seen": li.get("first_seen"),
        **{p: r["social"].get(p, {}).get("url") for p in ("Facebook", "Instagram", "X / Twitter", "YouTube", "TikTok")},
        "Facebook first seen": r["social"].get("Facebook", {}).get("first_seen"),
        "Directories": ", ".join(d["directory"] for d in r["directories"]),
        "Emails checked": "; ".join(f"{e['email']} ({e['verdict']})" for e in r["emails"]),
        "Red flags": "; ".join(s["red_flags"]), "Checked at": r["checked_at"],
    }


def to_excel(reports):
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as xw:
        pd.DataFrame([_summary_row(r) for r in reports]).to_excel(xw, sheet_name="Summary", index=False)
        pd.DataFrame([{"Company": r["company"], "Area": k, "Points": v[0], "Max": v[1]}
                      for r in reports for k, v in r["score"]["breakdown"].items()]
                     ).to_excel(xw, sheet_name="Score breakdown", index=False)
        pd.DataFrame([{"Company": r["company"], "Platform": p, **e}
                      for r in reports for p, e in r["social"].items()]
                     ).to_excel(xw, sheet_name="Social media", index=False)
        pd.DataFrame([{"Company": r["company"], **d} for r in reports for d in r["directories"]]
                     or [{"Company": "", "directory": "", "url": ""}]).to_excel(xw, sheet_name="Directories", index=False)
        pd.DataFrame([{"Company": r["company"], **e} for r in reports for e in r["emails"]]
                     or [{"Company": ""}]).to_excel(xw, sheet_name="Emails", index=False)
        for ws in xw.book.worksheets:
            for col in ws.columns:
                ws.column_dimensions[col[0].column_letter].width = min(
                    max(len(str(c.value or "")) for c in col) + 2, 60)
    return buf.getvalue()


def _e(x):
    return html.escape(str(x if x is not None else "-"))


def _link(u):
    return f'<a href="{_e(u)}" target="_blank">{_e(u)}</a>' if u else "-"


def to_html(reports):
    blocks = []
    for r in reports:
        s, w = r["score"], r["website"]
        col = "#1a7f37" if s["score"] >= 7 else "#bf8700" if s["score"] >= 5 else "#cf222e"
        bd = "".join(f"<tr><td>{_e(k)}</td><td>{v[0]} / {v[1]}</td></tr>" for k, v in s["breakdown"].items())
        soc = "".join(
            f"<tr><td>{_e(p)}</td><td>{'✅' if e.get('found') else '❌'}</td><td>{_link(e.get('url'))}</td>"
            f"<td>{_e(e.get('first_seen'))}</td><td>{_e(', '.join(f'{k}: {e[k]}' for k in ('followers','likes','employees_on_linkedin','company_size','founded') if e.get(k)) or '-')}</td></tr>"
            for p, e in r["social"].items())
        dirs = "".join(f"<li>{_e(d['directory'])} – {_link(d['url'])}</li>" for d in r["directories"]) or "<li>None found</li>"
        ems = "".join(f"<tr><td>{_e(e['email'])}</td><td>{_e(e['verdict'])}</td><td>{_e(e['type'])}</td>"
                      f"<td>{'Yes' if e['mx_ok'] else 'No'}</td><td>{'Yes' if e['matches_company_domain'] else 'No'}</td></tr>"
                      for e in r["emails"]) or "<tr><td colspan=5>No emails checked</td></tr>"
        flags = "".join(f"<li>{_e(f)}</li>" for f in s["red_flags"]) or "<li>None</li>"
        pos = "".join(f"<li>{_e(f)}</li>" for f in s["positives"]) or "<li>-</li>"
        blocks.append(f"""
<section>
 <div class="head"><div><h2>{_e(r['company'])}</h2><div class="muted">Checked {_e(r['checked_at'])}</div></div>
  <div class="score" style="border-color:{col};color:{col}">{s['score']}/10<small>{_e(s['verdict'])}</small></div></div>
 <div class="grid"><div><h3>Score breakdown</h3><table>{bd}</table></div>
  <div><h3>Strengths</h3><ul>{pos}</ul><h3>Red flags</h3><ul class="flags">{flags}</ul></div></div>
 <h3>Website & domain</h3><table>
  <tr><td>Website</td><td>{_link(w.get('website_url'))}</td></tr>
  <tr><td>Domain created</td><td>{_e(w.get('domain_created'))} ({_e(w.get('domain_created_source'))})</td></tr>
  <tr><td>Domain age</td><td>{_e(w.get('domain_age_years'))} years</td></tr>
  <tr><td>Reachable / HTTPS</td><td>{'Yes' if w.get('reachable') else 'No'} / {'Valid' if w.get('ssl',{}).get('valid') else 'No'}</td></tr>
  <tr><td>Mail server (MX)</td><td>{_e(', '.join(w.get('dns',{}).get('mx',[])[:2]) or 'None')}</td></tr>
  <tr><td>UAE phone / locations</td><td>{_e(', '.join(w.get('uae_phones',[])) or '-')} / {_e(', '.join(w.get('uae_mentions',[])) or '-')}</td></tr>
 </table>
 <h3>Social media</h3><table><tr><th>Platform</th><th>Found</th><th>Profile</th><th>First seen online</th><th>Details</th></tr>{soc}</table>
 <h3>Directories</h3><ul>{dirs}</ul>
 <h3>Emails</h3><table><tr><th>Email</th><th>Verdict</th><th>Type</th><th>MX</th><th>Company domain</th></tr>{ems}</table>
</section>""")
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>UAE Company Check</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;max-width:1000px;margin:30px auto;color:#222;padding:0 16px}}
section{{border:1px solid #ddd;border-radius:12px;padding:20px;margin-bottom:28px}}
.head{{display:flex;justify-content:space-between;align-items:center}} h2{{margin:0}}
.muted{{color:#777;font-size:13px}} .score{{border:3px solid;border-radius:12px;padding:10px 18px;font-size:34px;font-weight:700;text-align:center}}
.score small{{display:block;font-size:14px}} .grid{{display:grid;grid-template-columns:1fr 1fr;gap:20px}}
table{{border-collapse:collapse;width:100%;font-size:14px}} td,th{{border-bottom:1px solid #eee;padding:6px;text-align:left;vertical-align:top}}
.flags li{{color:#cf222e}} h3{{margin-top:22px}}
</style></head><body><h1>UAE Company Social Presence Report</h1>{''.join(blocks)}
<p class="muted">Sources: public web search, company website, RDAP/WHOIS, Wayback Machine, DNS. "First seen online" is the earliest public archive of a page and approximates its creation date.</p></body></html>"""
