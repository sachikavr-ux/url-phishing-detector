# backend/routes/extension.py
# Browser extension API endpoints.
# POST /api/extension/scan  — scan a URL
# GET  /api/extension/status — health check

import logging
from typing import Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from backend.modules.url_intelligence import analyze_url

logger = logging.getLogger(__name__)
router = APIRouter()


# ── Optional rule engine import ──────────────────────────────────────────────
try:
    from backend.modules.rule_engine import analyze_url_rules
    RULE_ENGINE_AVAILABLE = True
except Exception as e:
    logger.warning("Rule engine not available: %s", e)
    RULE_ENGINE_AVAILABLE = False


# ── Request model ────────────────────────────────────────────────────────────

class ExtensionScanRequest(BaseModel):
    url:    str
    source: Optional[str] = "extension"


# ── Scoring helpers ──────────────────────────────────────────────────────────

def _score_to_label(score: float) -> str:
    if score < 30:
        return "SAFE"
    if score < 70:
        return "SUSPICIOUS"
    return "MALICIOUS"


def _label_to_action(label: str) -> str:
    return {
        "SAFE":       "ALLOW",
        "BENIGN":     "ALLOW",
        "SUSPICIOUS": "WARN",
        "MALICIOUS":  "BLOCK",
    }.get(label, "WARN")


# ── Trusted domain allowlist ─────────────────────────────────────────────────
_TRUSTED_DOMAINS: frozenset = frozenset({
    "linkedin.com", "twitter.com", "x.com", "facebook.com",
    "instagram.com", "reddit.com", "tiktok.com", "youtube.com",
    "pinterest.com", "snapchat.com", "discord.com", "slack.com",
    "whatsapp.com", "telegram.org", "signal.org",
    "google.com", "bing.com", "yahoo.com", "duckduckgo.com",
    "gmail.com", "outlook.com", "office.com", "microsoft.com",
    "apple.com", "icloud.com",
    "amazon.com",
    "cloudflare.com", "fastly.com", "akamai.com",
    "github.com", "gitlab.com", "bitbucket.org",
    "stackoverflow.com", "npmjs.com", "pypi.org",
    "docker.com", "kubernetes.io", "digitalocean.com",
    "paypal.com", "stripe.com", "visa.com", "mastercard.com",
    "wikipedia.org", "bbc.com", "cnn.com", "reuters.com",
    "nytimes.com", "theguardian.com",
})


def _is_trusted_domain(domain: str) -> bool:
    d = domain.lower().lstrip("www.").split(":")[0]
    if d in _TRUSTED_DOMAINS:
        return True
    for apex in _TRUSTED_DOMAINS:
        if d.endswith("." + apex):
            return True
    return False


# ── Risk score extraction ────────────────────────────────────────────────────

def _extract_url_risk(result: dict) -> tuple:
    """
    Compute a 0–100 risk score and SAFE/SUSPICIOUS/MALICIOUS label.
    """
    domain = result.get("domain", "")
    ml     = result.get("ml_result", {})

    if _is_trusted_domain(domain):
        flags        = result.get("flags", [])
        flag_penalty = 0.0
        for f in flags:
            sev = f.get("severity", "low")
            if sev == "high":
                flag_penalty += 4.0
            elif sev == "medium":
                flag_penalty += 2.0
            else:
                flag_penalty += 0.5
        flag_penalty = min(flag_penalty, 10.0)
        risk_score   = min(round(5.0 + flag_penalty, 2), 15.0)
        return risk_score, _score_to_label(risk_score)

    ml_score  = float(ml.get("score", 0.0))
    flags     = result.get("flags", [])
    has_flags = len(flags) > 0
    age_flag  = result.get("domain_age_flag", False)

    if ml.get("label") == "MALICIOUS" and not has_flags and not age_flag:
        ml_score = ml_score * 0.60

    base_score = round(ml_score * 100, 2)

    flag_penalty = 0.0
    for f in flags:
        sev = f.get("severity", "low")
        if sev == "high":
            flag_penalty += 8.0
        elif sev == "medium":
            flag_penalty += 4.0
        else:
            flag_penalty += 1.0
    flag_penalty = min(flag_penalty, 20.0)

    age_penalty = 5.0 if age_flag else 0.0
    risk_score  = min(round(base_score + flag_penalty + age_penalty, 2), 100.0)
    label       = _score_to_label(risk_score)

    if label == "MALICIOUS":
        typo_suspect = result.get("typosquatting", {}).get(
            "is_typosquatting_suspect", False
        )
        ct_fresh = result.get("cert_transparency", {}).get(
            "is_freshly_certified", False
        )
        has_corroboration = has_flags or age_flag or typo_suspect or ct_fresh

        if not has_corroboration:
            risk_score = min(risk_score, 69.0)
            label      = "SUSPICIOUS"

    return risk_score, label


# ── Threat summary builder ───────────────────────────────────────────────────

def _build_threat_summary(result: dict, score: float, label: str) -> str:
    parts = []

    ml = result.get("ml_result", {})
    if ml.get("label") == "MALICIOUS":
        parts.append(
            f"ML model classified URL as malicious "
            f"({int(ml.get('score', 0) * 100)}% confidence)."
        )

    if result.get("domain_age_flag"):
        age = result.get("domain_age_days", "unknown")
        parts.append(f"Domain is only {age} days old.")

    s = result.get("ssl", {})
    if not s.get("has_ssl"):
        parts.append("URL uses plain HTTP — no SSL.")
    elif s.get("is_self_signed"):
        parts.append("SSL certificate is self-signed.")
    elif s.get("is_expired"):
        parts.append("SSL certificate has expired.")

    hop_count = result.get("redirect_count", 0)
    if hop_count > 2:
        parts.append(f"Redirects through {hop_count} hops.")

    typo = result.get("typosquatting", {})
    if typo.get("is_typosquatting_suspect"):
        brand = typo.get("closest_brand", "")
        dist  = typo.get("edit_distance",  0)
        parts.append(
            f"Typosquatting suspected — closely resembles \"{brand}\" "
            f"(edit distance: {dist})."
        )

    cert = result.get("cert_transparency", {})
    if cert.get("is_freshly_certified"):
        days = cert.get("days_since_issued", 0)
        parts.append(
            f"SSL certificate issued only {days} day(s) ago — "
            f"freshly certified domains are a common phishing indicator."
        )

    flags = result.get("flags", [])
    if not parts and flags:
        flag_names = [f.get("flag", f.get("description", "")) for f in flags[:3]]
        parts.append(
            f"Risk flags: {', '.join(n for n in flag_names if n)}."
        )

    return " ".join(parts) or f"{label} — risk score {score:.1f}/100."


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.post("/extension/scan", summary="Scan a URL from the browser extension",
             tags=["Extension"])
async def extension_scan(req: ExtensionScanRequest):
    try:
        result               = analyze_url(req.url)
        score, label         = _extract_url_risk(result)
        result["risk_score"] = score
        result["label"]      = label
        action               = _label_to_action(label)

        threat_summary = _build_threat_summary(result, score, label)

        rule_hits = []
        if RULE_ENGINE_AVAILABLE:
            try:
                rule_result = analyze_url_rules(req.url)
                rule_hits = [h.get("name", "") for h in rule_result.get("hits", [])]
            except Exception as re_ex:
                logger.warning("Rule engine error: %s", re_ex)

        return {
            "status":             "success",
            "url":                req.url,
            "risk_score":         score,
            "label":              label,
            "verdict":            label,
            "threat_summary":     threat_summary,
            "recommended_action": action,
            "details": {
                "domain":     result.get("domain", ""),
                "ssl_valid":  result.get("ssl", {}).get("is_valid", False),
                "domain_age": result.get("domain_age_days"),
                "flags":      [
                    f.get("flag", "") for f in result.get("flags", [])[:5]
                ],
            },
        }

    except Exception as e:
        logger.error("Extension scan error: %s", e, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={
                "status":  "error",
                "message": f"Extension scan failed: {str(e)[:150]}",
            }
        )


@router.get("/extension/status", summary="Extension ping / health check",
            tags=["Extension"])
async def extension_status():
    return {
        "status":  "online",
        "version": "1.0.0",
        "message": "URL Phishing Detector backend is running.",
    }
