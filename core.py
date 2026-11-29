"""
UAE Company Social Presence Checker - analysis engine.

Uses only free, public sources (no paid API keys required):
  * Web search (DuckDuckGo via ddgs; optional SerpAPI / Brave keys for better results)
  * Company website homepage (social links, emails, UAE phone/address)
  * RDAP / WHOIS for domain creation date, Wayback Machine for first-seen dates
  * DNS (MX / SPF / DMARC) and SMTP checks for email validity
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from difflib import SequenceMatcher
from urllib.parse import urlparse

import requests

try:
    import tldextract
    _TLD = tldextract.TLDExtract(suffix_list_urls=())  # offline, bundled list
except Exception:  # pragma: no cover
    _TLD = None

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
HEADERS = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
TIMEOUT = 15

# --------------------------------------------------------------------------
# Reference lists
# --------------------------------------------------------------------------
SOCIAL_PLATFORMS = {
    "LinkedIn": ["linkedin.com/company", "linkedin.com/showcase"],
    "Facebook": ["facebook.com", "fb.com"],
    "Instagram": ["instagram.com"],
    "X / Twitter": ["twitter.com", "x.com"],
    "YouTube": ["youtube.com"],
    "TikTok": ["tiktok.com"],
}

# UAE business directories & registries (domain, display name)
UAE_DIRECTORIES = [
    ("yellowpages-uae.com", "Yellow Pages UAE"),
    ("uae.kompass.com", "Kompass UAE"),
    ("zawya.com", "Zawya (LSEG)"),
    ("connect.ae", "Connect.ae"),
    ("2gis.ae", "2GIS UAE"),
    ("dubaichamber.com", "Dubai Chamber"),
    ("dcciinfo.ae", "Dubai Chamber Info"),
    ("dmcc.ae", "DMCC Directory"),
    ("difc.ae", "DIFC Public Register"),
    ("adgm.com", "ADGM Public Register"),
    ("dnb.com", "Dun & Bradstreet"),
    ("crunchbase.com", "Crunchbase"),
    ("bayt.com", "Bayt.com"),
    ("naukrigulf.com", "Naukrigulf"),
    ("glassdoor.com", "Glassdoor"),
    ("clutch.co", "Clutch"),
    ("goodfirms.co", "GoodFirms"),
    ("opencorporates.com", "OpenCorporates"),
    ("dubaidir.com", "Dubai Directory"),
    ("uaecontact.com", "UAE Contact"),
    ("emiratesyp.com", "Emirates Yellow Pages"),
]

FREE_EMAIL = {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
              "icloud.com", "aol.com", "gmx.com", "proton.me", "protonmail.com",
              "yandex.com", "mail.com", "zoho.com", "msn.com", "ymail.com"}
DISPOSABLE_EMAIL = {"mailinator.com", "10minutemail.com", "guerrillamail.com",
                    "tempmail.com", "temp-mail.org", "yopmail.com", "trashmail.com",
                    "getnada.com", "sharklasers.com", "dispostable.com"}

# Domains that are never the company's own website
NOT_OFFICIAL = set(d for d, _ in UAE_DIRECTORIES) | {
    "linkedin.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
    "youtube.com", "tiktok.com", "wikipedia.org", "google.com", "bing.com",
    "maps.google.com", "gulfnews.com", "khaleejtimes.com", "thenationalnews.com",
    "indeed.com", "zoominfo.com", "rocketreach.co", "apollo.io", "pinterest.com",
    "tripadvisor.com", "booking.com", "amazon.com", "noon.com", "bloomberg.com",
    "reuters.com", "signalhire.com", "lusha.com", "cbinsights.com", "pitchbook.com",
    "duckduckgo.com", "wikidata.org", "threads.net", "snapchat.com", "medium.com",
    "github.com", "trustpilot.com", "yelp.com", "emis.com", "ae.linkedin.com",
}

UAE_HINTS = ["dubai", "abu dhabi", "sharjah", "ajman", "ras al khaimah", "fujairah",
             "umm al quwain", "united arab emirates", "u.a.e", " uae"]
UAE_PHONE_RE = re.compile(r"(?:\+|00)\s?971[\s\-\.]?\(?\d{1,2}\)?[\s\-\.]?\d{3}[\s\-\.]?\d{3,4}")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
EMAIL_STRICT = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}$")


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def registered_domain(url_or_host: str) -> str:
    host = url_or_host.lower().strip()
    if "://" in host:
        host = urlparse(host).netloc
    host = host.split("@")[-1].split(":")[0].strip("/")
    if host.startswith("www."):
        host = host[4:]
    if _TLD:
        ext = _TLD(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
    return host


def _norm(s: str) -> str:
    s = s.lower()
    s = re.sub(r"\b(llc|l\.l\.c|fze|fz|fzco|fz-llc|dmcc|est|establishment|co|company|"
               r"trading|group|holding|limited|ltd|pjsc|psc|inc|the|and|&)\b", " ", s)
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def name_similarity(company: str, text: str) -> float:
    a, b = _norm(company), _norm(text)
    if not a or not b:
        return 0.0
    tokens = [t for t in a.split() if len(t) > 2] or a.split()
    hit = sum(1 for t in tokens if t in b) / len(tokens)
    return max(hit, SequenceMatcher(None, a, b[: len(a) + 20]).ratio())


def _get(url, **kw):
    kw.setdefault("timeout", TIMEOUT)
    kw.setdefault("headers", HEADERS)
    return requests.get(url, **kw)


def years_since(d: dt.date | None) -> float | None:
    if not d:
        return None
    return round((dt.date.today() - d).days / 365.25, 1)


# --------------------------------------------------------------------------
# Web search (free by default; keys optional)
# --------------------------------------------------------------------------
class Searcher:
    def __init__(self, serpapi_key: str = "", brave_key: str = "", delay: float = 1.2):
        self.serpapi_key = serpapi_key or os.getenv("SERPAPI_KEY", "")
        self.brave_key = brave_key or os.getenv("BRAVE_API_KEY", "")
        self.delay = delay
        self.log: list[str] = []

    def search(self, query: str, n: int = 10) -> list[dict]:
        """Returns list of {title, url, snippet}."""
        for fn in (self._serpapi, self._brave, self._ddg):
            try:
                res = fn(query, n)
                if res:
                    return res
            except Exception as e:  # keep going to the next provider
                self.log.append(f"{fn.__name__}: {e}")
        return []

    def _serpapi(self, q, n):
        if not self.serpapi_key:
            return []
        r = _get("https://serpapi.com/search.json",
                 params={"q": q, "num": n, "api_key": self.serpapi_key, "gl": "ae"})
        return [{"title": x.get("title", ""), "url": x.get("link", ""),
                 "snippet": x.get("snippet", "")} for x in r.json().get("organic_results", [])]

    def _brave(self, q, n):
        if not self.brave_key:
            return []
        r = _get("https://api.search.brave.com/res/v1/web/search",
                 params={"q": q, "count": n, "country": "AE"},
                 headers={"X-Subscription-Token": self.brave_key, "Accept": "application/json"})
        return [{"title": x.get("title", ""), "url": x.get("url", ""),
                 "snippet": re.sub("<[^>]+>", "", x.get("description", ""))}
                for x in r.json().get("web", {}).get("results", [])]

    def _ddg(self, q, n):
        from ddgs import DDGS
        for attempt in range(3):
            try:
                time.sleep(self.delay * (attempt + 1))
                res = DDGS().text(q, region="xa-en", max_results=n) or []
                return [{"title": x.get("title", ""), "url": x.get("href", ""),
                         "snippet": x.get("body", "")} for x in res]
            except Exception as e:
                last = e
        raise last


# --------------------------------------------------------------------------
# Domain / website checks
# --------------------------------------------------------------------------
def find_official_website(company: str, results: list[dict]) -> str | None:
    best, best_score = None, 0.0
    key = _norm(company).replace(" ", "")
    for i, r in enumerate(results):
        url = r.get("url", "")
        if not url.startswith("http"):
            continue
        dom = registered_domain(url)
        if dom in NOT_OFFICIAL or any(dom.endswith("." + x) for x in NOT_OFFICIAL):
            continue
        label = dom.split(".")[0]
        s = name_similarity(company, r.get("title", "") + " " + label)
        if label and (label in key or key[:6] in label):
            s += 0.5
        if dom.endswith(".ae"):
            s += 0.2
        s -= i * 0.03  # earlier results rank higher
        if s > best_score:
            best, best_score = dom, s
    return best if best_score >= 0.6 else None


def rdap_creation(domain: str) -> dt.date | None:
    urls = [f"https://rdap.org/domain/{domain}"]
    if domain.endswith(".ae"):
        urls.insert(0, f"https://rdap.aeda.net.ae/rdap/domain/{domain}")
    for u in urls:
        try:
            j = _get(u, headers={"Accept": "application/rdap+json"}).json()
            for ev in j.get("events", []):
                if ev.get("eventAction") == "registration":
                    return dt.date.fromisoformat(ev["eventDate"][:10])
        except Exception:
            continue
    return None


def whois_creation(domain: str) -> tuple[dt.date | None, dict]:
    info = {}
    try:
        import whois
        w = whois.whois(domain)
        c = w.creation_date
        if isinstance(c, list):
            c = min(x for x in c if x)
        info = {"registrar": w.registrar, "expiry": str(w.expiration_date)[:10]
                if w.expiration_date else None}
        if isinstance(c, dt.datetime):
            return c.date(), info
        if isinstance(c, dt.date):
            return c, info
    except Exception:
        pass
    return None, info


def wayback_first_seen(url: str) -> dt.date | None:
    try:
        r = _get("https://web.archive.org/cdx/search/cdx",
                 params={"url": url, "limit": 1, "output": "json", "fl": "timestamp"})
        rows = r.json()
        if len(rows) > 1:
            ts = rows[1][0]
            return dt.date(int(ts[:4]), int(ts[4:6]), int(ts[6:8]))
    except Exception:
        pass
    return None


def ssl_info(domain: str) -> dict:
    out = {"valid": False}
    for host in (domain, "www." + domain):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=host) as ss:
                    cert = ss.getpeercert()
            issuer = dict(x[0] for x in cert.get("issuer", []))
            out = {"valid": True, "issuer": issuer.get("organizationName"),
                   "expires": cert.get("notAfter")}
            break
        except Exception as e:
            out["error"] = str(e)[:120]
    return out


def fetch_homepage(domain: str) -> dict:
    out = {"reachable": False, "final_url": None, "html": "", "title": ""}
    for u in (f"https://{domain}", f"https://www.{domain}", f"http://{domain}"):
        try:
            r = _get(u, allow_redirects=True)
            if r.status_code < 400 and len(r.text) > 200:
                m = re.search(r"<title[^>]*>(.*?)</title>", r.text, re.I | re.S)
                out.update(reachable=True, final_url=r.url, html=r.text[:2_000_000],
                           title=(m.group(1).strip() if m else "")[:200])
                break
        except Exception:
            continue
    return out


def extract_from_html(html: str, domain: str) -> dict:
    links = re.findall(r'href=["\']([^"\']+)["\']', html, re.I)
    social = {}
    for plat, pats in SOCIAL_PLATFORMS.items():
        for l in links:
            ll = l.lower()
            if any(p in ll for p in pats) and not re.search(r"/(sharer|share|intent|plugins|dialog)", ll):
                social.setdefault(plat, l.split("?")[0])
                break
    text = re.sub(r"<[^>]+>", " ", html)
    emails = {e.lower() for e in EMAIL_RE.findall(html)
              if not e.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"))
              and "sentry" not in e.lower() and "example" not in e.lower()}
    phones = sorted(set(p.strip() for p in UAE_PHONE_RE.findall(text)))[:5]
    low = text.lower()
    uae_hits = sorted({h.strip() for h in UAE_HINTS if h in low})
    return {"social_links": social, "emails": sorted(emails)[:15],
            "uae_phones": phones, "uae_mentions": uae_hits}


# --------------------------------------------------------------------------
# Email checks
# --------------------------------------------------------------------------
def dns_records(domain: str) -> dict:
    out = {"mx": [], "spf": False, "dmarc": False}
    try:
        import dns.resolver
        res = dns.resolver.Resolver()
        res.lifetime = 8
        try:
            out["mx"] = sorted(str(r.exchange).rstrip(".") for r in res.resolve(domain, "MX"))
        except Exception:
            pass
        try:
            out["spf"] = any("v=spf1" in r.to_text() for r in res.resolve(domain, "TXT"))
        except Exception:
            pass
        try:
            out["dmarc"] = any("V=DMARC1" in r.to_text().upper()
                               for r in res.resolve("_dmarc." + domain, "TXT"))
        except Exception:
            pass
    except ImportError:
        pass
    return out


def smtp_probe(email: str, mx: str) -> str:
    """Returns 'accepted', 'rejected', 'catch-all' or 'unknown'.
    Many home/office networks block port 25 - result will then be 'unknown'."""
    import smtplib
    import random
    import string
    try:
        with smtplib.SMTP(mx, 25, timeout=10) as s:
            s.helo("verify.local")
            s.mail("check@verify.local")
            code, _ = s.rcpt(email)
            fake = "".join(random.choices(string.ascii_lowercase, k=14)) + "@" + email.split("@")[1]
            code_fake, _ = s.rcpt(fake)
            if code in (250, 251) and code_fake in (250, 251):
                return "catch-all"
            if code in (250, 251):
                return "accepted"
            if code >= 500:
                return "rejected"
    except Exception:
        pass
    return "unknown"


def check_email(email: str, company_domain: str | None, do_smtp: bool = False,
                _dns_cache: dict | None = None) -> dict:
    email = email.strip().lower()
    r = {"email": email, "syntax_ok": bool(EMAIL_STRICT.match(email)), "domain": None,
         "mx_ok": False, "type": "", "matches_company_domain": False, "smtp": "skipped",
         "verdict": "Invalid"}
    if not r["syntax_ok"]:
        r["type"] = "bad syntax"
        return r
    dom = email.split("@")[1]
    r["domain"] = dom
    cache = _dns_cache if _dns_cache is not None else {}
    if dom not in cache:
        cache[dom] = dns_records(dom)
    recs = cache[dom]
    r["mx_ok"] = bool(recs["mx"])
    r["type"] = ("disposable" if dom in DISPOSABLE_EMAIL else
                 "free/personal" if dom in FREE_EMAIL else "corporate")
    if company_domain:
        r["matches_company_domain"] = registered_domain(dom) == registered_domain(company_domain)
    if do_smtp and recs["mx"]:
        r["smtp"] = smtp_probe(email, recs["mx"][0])
    if not r["mx_ok"] or r["type"] == "disposable" or r["smtp"] == "rejected":
        r["verdict"] = "Invalid"
    elif r["type"] == "free/personal":
        r["verdict"] = "Valid but personal (red flag for a company)"
    elif r["smtp"] == "accepted":
        r["verdict"] = "Valid (mailbox confirmed)"
    else:
        r["verdict"] = "Valid domain (mailbox not confirmed)"
    return r


# --------------------------------------------------------------------------
# Social profile enrichment from search snippets / public pages
# --------------------------------------------------------------------------
def _num(s: str) -> int | None:
    s = s.replace(",", "").strip().upper()
    mult = 1
    if s.endswith("K"):
        mult, s = 1_000, s[:-1]
    elif s.endswith("M"):
        mult, s = 1_000_000, s[:-1]
    try:
        return int(float(s) * mult)
    except ValueError:
        return None


def parse_linkedin_text(text: str) -> dict:
    out = {}
    t = text.replace(" ", " ")
    m = re.search(r"([\d.,]+[KM]?)\s+followers", t, re.I)
    if m:
        out["followers"] = _num(m.group(1))
    m = re.search(r"Company size:?\s*([\d,]+\s*[-–]\s*[\d,]+|[\d,]+\+?)\s*employees", t, re.I)
    if m:
        out["company_size"] = m.group(1).replace(" ", "") + " employees"
    m = (re.search(r"(?:View all|See all)\s+([\d,]+)\s+employees", t, re.I)
         or re.search(r"([\d,]+)\s+(?:employees on LinkedIn|associated members)", t, re.I))
    if m:
        out["employees_on_linkedin"] = _num(m.group(1))
    m = re.search(r"Founded:?\s*((?:19|20)\d{2})", t, re.I)
    if m:
        out["founded"] = int(m.group(1))
    m = re.search(r"Headquarters:?\s*([A-Za-z ,]+?)(?:\s{2}|\.|Type|Founded|$)", t)
    if m:
        out["headquarters"] = m.group(1).strip()[:60]
    m = re.search(r"Industr(?:y|ies):?\s*([A-Za-z &,\-]+?)(?:\s{2}|\.|Company size|$)", t)
    if m:
        out["industry"] = m.group(1).strip()[:60]
    return out


def parse_facebook_text(text: str) -> dict:
    out = {}
    m = re.search(r"([\d.,]+[KM]?)\s+likes", text, re.I)
    if m:
        out["likes"] = _num(m.group(1))
    m = re.search(r"([\d.,]+[KM]?)\s+followers", text, re.I)
    if m:
        out["followers"] = _num(m.group(1))
    m = re.search(r"([\d.,]+[KM]?)\s+talking about this", text, re.I)
    if m:
        out["talking_about"] = _num(m.group(1))
    return out


def parse_generic_followers(text: str) -> dict:
    m = re.search(r"([\d.,]+[KM]?)\s+(followers|subscribers)", text, re.I)
    return {"followers": _num(m.group(1))} if m else {}


def try_public_page(url: str) -> str:
    """Public profile pages sometimes expose og:description with counts."""
    try:
        r = _get(url, allow_redirects=True)
        if r.status_code == 200:
            metas = re.findall(r'<meta[^>]+(?:property|name)=["\'](?:og:description|description)["\'][^>]*content=["\']([^"\']+)', r.text, re.I)
            return " ".join(metas)[:2000]
    except Exception:
        pass
    return ""


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
def score(report: dict) -> dict:
    parts, flags, positives = {}, [], []
    w = report["website"]

    # 1) Website & domain  (max 3.0)
    s = 0.0
    if w.get("domain"):
        if w.get("reachable"):
            s += 0.5
        else:
            flags.append("Website found but not reachable")
        if w.get("ssl", {}).get("valid"):
            s += 0.4
        else:
            flags.append("No valid HTTPS certificate")
        age = w.get("domain_age_years")
        if age is None:
            s += 0.4
            flags.append("Domain age could not be confirmed")
        elif age >= 5:
            s += 1.4; positives.append(f"Domain is {age} years old")
        elif age >= 3:
            s += 1.1
        elif age >= 1:
            s += 0.7
        else:
            s += 0.2; flags.append(f"Very new domain ({age} years)")
        if w.get("uae_phones") or w.get("uae_mentions"):
            s += 0.4
        else:
            flags.append("No UAE phone/address found on website")
        if w.get("dns", {}).get("mx"):
            s += 0.3
    else:
        flags.append("No official website/domain found")
    parts["Website & domain"] = (round(min(s, 3.0), 2), 3.0)

    # 2) LinkedIn  (max 2.5)
    li = report["social"].get("LinkedIn", {})
    s = 0.0
    if li.get("found"):
        s += 1.0
        emp = li.get("employees_on_linkedin") or 0
        size = li.get("company_size", "")
        size_lo = _num(re.split(r"[-–+ ]", size)[0]) if size else 0
        n = max(emp, size_lo or 0)
        if n >= 51:
            s += 1.0; positives.append(f"LinkedIn shows ~{n}+ employees")
        elif n >= 11:
            s += 0.7
        elif n >= 2:
            s += 0.4
        elif n == 0:
            s += 0.2
            flags.append("LinkedIn employee count not visible")
        else:
            flags.append("LinkedIn shows only 1 employee")
        f = li.get("followers") or 0
        s += 0.5 if f >= 1000 else 0.3 if f >= 200 else 0.1 if f > 0 else 0
    else:
        flags.append("No LinkedIn company page found")
    parts["LinkedIn"] = (round(min(s, 2.5), 2), 2.5)

    # 3) Other social media  (max 2.0)
    weights = {"Facebook": 0.6, "Instagram": 0.5, "X / Twitter": 0.3,
               "YouTube": 0.3, "TikTok": 0.3}
    s = sum(wt for p, wt in weights.items() if report["social"].get(p, {}).get("found"))
    if s == 0:
        flags.append("No Facebook/Instagram/X/YouTube/TikTok presence found")
    parts["Other social media"] = (round(min(s, 2.0), 2), 2.0)

    # 4) Directories  (max 1.5)
    nd = len(report["directories"])
    parts["Business directories"] = (round(min(nd * 0.3, 1.5), 2), 1.5)
    if nd == 0:
        flags.append("Not listed in any UAE/business directory checked")
    elif nd >= 3:
        positives.append(f"Listed in {nd} directories")

    # 5) Email  (max 1.0)
    em = report["emails"]
    s = 0.0
    if em:
        good = [e for e in em if e["verdict"].startswith("Valid") and e["type"] == "corporate"]
        on_dom = [e for e in good if e["matches_company_domain"]]
        if on_dom:
            s = 1.0
        elif good:
            s = 0.6
        if any(e["type"] == "free/personal" for e in em):
            s = max(s - 0.4, 0); flags.append("Company uses free/personal email (e.g. Gmail)")
        if any(e["verdict"] == "Invalid" for e in em):
            flags.append("One or more email addresses are invalid")
    elif w.get("dns", {}).get("mx"):
        s = 0.5
    else:
        flags.append("No email address / mail server found")
    parts["Email validity"] = (round(min(s, 1.0), 2), 1.0)

    total = sum(v[0] for v in parts.values())
    final = max(1, min(10, round(total)))
    verdict = {10: "Excellent", 9: "Excellent", 8: "Strong", 7: "Good", 6: "Fair",
               5: "Average", 4: "Weak", 3: "Poor", 2: "Very poor", 1: "Very poor"}[final]
    return {"score": final, "raw": round(total, 1), "verdict": verdict,
            "breakdown": parts, "red_flags": flags, "positives": positives}


# --------------------------------------------------------------------------
# Main orchestration
# --------------------------------------------------------------------------
def analyze_company(company: str, website: str = "", emails: list[str] | None = None,
                    searcher: Searcher | None = None, smtp_check: bool = False,
                    progress=None) -> dict:
    searcher = searcher or Searcher()
    p = progress or (lambda msg, frac: None)
    emails = [e for e in (emails or []) if e.strip()]
    report = {"company": company, "checked_at": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
              "website": {}, "social": {}, "directories": [], "emails": [], "sources": []}

    # Step 1 - general search
    p("Searching the web for the company…", 0.05)
    general = searcher.search(f'"{company}" UAE', 10) + searcher.search(f"{company} Dubai official website", 8)

    # Step 2 - website / domain
    domain = registered_domain(website) if website else find_official_website(company, general)
    if not domain and emails:
        d = registered_domain(emails[0].split("@")[-1])
        if d not in FREE_EMAIL:
            domain = d
    w = {"domain": domain}
    if domain:
        p(f"Checking domain {domain}…", 0.2)
        with ThreadPoolExecutor(6) as ex:
            f_home = ex.submit(fetch_homepage, domain)
            f_rdap = ex.submit(rdap_creation, domain)
            f_whois = ex.submit(whois_creation, domain)
            f_wb = ex.submit(wayback_first_seen, domain)
            f_ssl = ex.submit(ssl_info, domain)
            f_dns = ex.submit(dns_records, domain)
            home = f_home.result()
            created = f_rdap.result()
            wcreated, winfo = f_whois.result()
            created = created or wcreated
            first_seen = f_wb.result()
            w.update(ssl=f_ssl.result(), dns=f_dns.result(), registrar=winfo.get("registrar"),
                     domain_expiry=winfo.get("expiry"))
        w.update(reachable=home["reachable"], website_url=home["final_url"] or f"https://{domain}",
                 page_title=home["title"],
                 domain_created=str(created) if created else None,
                 domain_created_source="RDAP/WHOIS" if created else None,
                 wayback_first_seen=str(first_seen) if first_seen else None)
        best = created or first_seen
        if not created and first_seen:
            w["domain_created_source"] = "Wayback Machine (first archived – approximate)"
            w["domain_created"] = str(first_seen)
        w["domain_age_years"] = years_since(best)
        extracted = extract_from_html(home["html"], domain) if home["html"] else {
            "social_links": {}, "emails": [], "uae_phones": [], "uae_mentions": []}
        w.update(uae_phones=extracted["uae_phones"], uae_mentions=extracted["uae_mentions"],
                 social_links_on_site=extracted["social_links"], emails_on_site=extracted["emails"])
    report["website"] = w

    # Step 3 - social profiles
    site_links = w.get("social_links_on_site", {})
    plats = list(SOCIAL_PLATFORMS.items())
    for i, (plat, pats) in enumerate(plats):
        p(f"Checking {plat}…", 0.3 + 0.35 * i / len(plats))
        site = pats[0].split("/")[0]
        q_site = "linkedin.com/company" if plat == "LinkedIn" else site
        res = searcher.search(f'{company} UAE site:{q_site}', 6)
        entry = {"found": False}
        url = site_links.get(plat)
        snippet = ""
        for r in res:
            u = r["url"].lower()
            if not any(pt in u for pt in pats):
                continue
            sim = name_similarity(company, r["title"] + " " + u)
            if url and registered_domain(url) == registered_domain(u) and \
                    url.rstrip("/").split("/")[-1].lower() in u:
                snippet = r["title"] + " " + r["snippet"]
                break
            if not url and sim >= 0.6:
                url, snippet = r["url"], r["title"] + " " + r["snippet"]
                break
        if url:
            entry.update(found=True, url=url,
                         linked_from_website=bool(site_links.get(plat)))
            extra = try_public_page(url) if plat in ("LinkedIn", "Facebook", "Instagram", "YouTube") else ""
            text = f"{snippet} {extra}"
            if plat == "LinkedIn":
                more = searcher.search(f'"{company}" linkedin employees', 5)
                text += " " + " ".join(r["snippet"] for r in more if "linkedin.com" in r["url"])
                entry.update(parse_linkedin_text(text))
            elif plat == "Facebook":
                entry.update(parse_facebook_text(text))
            else:
                entry.update(parse_generic_followers(text))
            fs = wayback_first_seen(url.split("?")[0])
            entry["first_seen"] = str(fs) if fs else None
            entry["first_seen_note"] = "Earliest public archive of the page (proxy for page creation date)"
        report["social"][plat] = entry

    # Step 4 - directories
    p("Checking UAE business directories…", 0.7)
    found_dirs = {}
    pool = general[:]
    pool += searcher.search(f'"{company}" UAE directory listing', 10)
    pool += searcher.search(f'"{company}" site:yellowpages-uae.com OR site:zawya.com OR site:kompass.com OR site:connect.ae', 10)
    pool += searcher.search(f'"{company}" site:bayt.com OR site:glassdoor.com OR site:crunchbase.com OR site:dnb.com', 10)
    for r in pool:
        dom = r["url"].lower()
        for dd, name in UAE_DIRECTORIES:
            if dd in dom and name not in found_dirs and name_similarity(company, r["title"] + " " + r["snippet"]) >= 0.6:
                found_dirs[name] = r["url"]
    report["directories"] = [{"directory": k, "url": v} for k, v in found_dirs.items()]

    # News / mentions
    report["press_mentions"] = [
        {"title": r["title"], "url": r["url"]} for r in general
        if any(n in r["url"] for n in ("gulfnews", "khaleejtimes", "thenationalnews", "zawya",
                                         "arabianbusiness", "wam.ae", "gulfbusiness", "magnitt"))][:5]

    # Step 5 - emails
    p("Validating email addresses…", 0.85)
    to_check = emails or w.get("emails_on_site", [])[:5]
    cache = {}
    report["emails"] = [check_email(e, domain, smtp_check, cache) for e in to_check]
    report["emails_source"] = "provided by you" if emails else "found on company website"

    p("Scoring…", 0.95)
    report["score"] = score(report)
    report["search_errors"] = searcher.log[-5:]
    p("Done", 1.0)
    return report


if __name__ == "__main__":  # quick CLI
    import sys
    name = " ".join(sys.argv[1:]) or "Emaar Properties"
    print(json.dumps(analyze_company(name, progress=lambda m, f: print(f"[{int(f*100)}%] {m}")),
                     indent=2, default=str))
