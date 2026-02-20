from fastapi import FastAPI
from pydantic import BaseModel
import whois
import tldextract
from urllib.parse import urlparse
import requests
import datetime
import re

app = FastAPI()

class URLRequest(BaseModel):
    url: str

def check_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age = (datetime.datetime.now() - creation_date).days
            return age
        else:
            return None
    except:
        return None

def analyze_url(url):
    risk_score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc

    # 1️⃣ Check HTTPS
    if not url.startswith("https"):
        risk_score += 20
        reasons.append("Does not use HTTPS")

    # 2️⃣ Check for IP address
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
        risk_score += 30
        reasons.append("Uses IP address instead of domain")

    # 3️⃣ Suspicious keywords
    suspicious_keywords = ["login", "verify", "update", "secure", "bank", "account"]
    for word in suspicious_keywords:
        if word in url.lower():
            risk_score += 10
            reasons.append(f"Contains suspicious keyword: {word}")

    # 4️⃣ Domain age
    extracted = tldextract.extract(url)
    full_domain = extracted.domain + "." + extracted.suffix
    age = check_domain_age(full_domain)

    if age is not None:
        if age < 30:
            risk_score += 40
            reasons.append("Domain is less than 30 days old")
    else:
        risk_score += 10
        reasons.append("Could not verify domain age")

    # Verdict
    if risk_score >= 60:
        verdict = "Dangerous"
    elif risk_score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    return {
        "risk_score": risk_score,
        "reasons": reasons,
        "verdict": verdict
    }

@app.post("/analyze")
def analyze(data: URLRequest):
    return analyze_url(data.url)