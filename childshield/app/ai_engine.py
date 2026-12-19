"""AI-assisted report analysis bridge.

Execution order:
1. If an external pretrained AI API endpoint & key are explicitly configured via env vars,
   invoke it securely over HTTPS (never faked).
2. Otherwise, if the compiled C++17 engine binary exists (`cpp_engine/build/childshield_engine`),
   run the C++ engine via stdin/stdout JSON.
3. Otherwise, execute the synchronized pure-Python fallback implementation of the exact same
   TF-IDF cosine similarity, hazard keyword extraction, geo-proximity, and priority scoring
   algorithms, clearly labelled as `python_fallback_demo`.

Human verification is always mandatory. AI never confirms allegations or rejects reports.
"""
from __future__ import annotations

import json
import math
import re
import subprocess
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

from app.config import (
    CPP_ENGINE_CANDIDATES,
    EXTERNAL_AI_API_KEY,
    EXTERNAL_AI_ENDPOINT,
    EXTERNAL_AI_MODEL,
)

STOP_WORDS = {
    "a", "an", "the", "and", "or", "but", "in", "on", "at", "to", "for",
    "of", "with", "by", "from", "as", "is", "are", "was", "were", "be",
    "been", "being", "have", "has", "had", "do", "does", "did", "that",
    "this", "these", "those", "it", "its", "they", "them", "their", "we",
    "our", "i", "my", "me", "you", "your", "he", "she", "his", "her",
    "near", "very", "also", "around", "about", "there", "here", "who",
    "when", "where", "which", "while", "during", "some", "many", "more",
    "most", "other", "into", "over", "under", "after", "before", "seen",
    "saw", "suspected", "reported", "report", "possible", "appears",
}

HIGH_RISK_RULES = [
    ("locked", 24.0, "Potential restricted movement / confinement"),
    ("trafficking", 28.0, "Alleged trafficking indicator"),
    ("trafficked", 28.0, "Alleged trafficking indicator"),
    ("debt bondage", 28.0, "Alleged bonded labour indicator"),
    ("bonded", 25.0, "Alleged bonded labour indicator"),
    ("beaten", 26.0, "Alleged physical abuse"),
    ("abuse", 22.0, "Alleged mistreatment or abuse"),
    ("injured", 22.0, "Reported injury or unsafe incident"),
    ("injury", 20.0, "Reported injury or unsafe incident"),
    ("toxic", 22.0, "Exposure to toxic chemicals/materials"),
    ("chemical", 20.0, "Exposure to hazardous chemicals"),
    ("chemicals", 20.0, "Exposure to hazardous chemicals"),
    ("acid", 24.0, "Exposure to corrosive substances"),
    ("firecracker", 25.0, "Explosive/pyrotechnic workplace hazard"),
    ("furnace", 22.0, "High-temperature industrial hazard"),
    ("welding", 20.0, "Hot-work / welding hazard"),
    ("machinery", 18.0, "Heavy machinery exposure"),
    ("scaffolding", 20.0, "Working at heights / fall hazard"),
    ("night shift", 22.0, "Alleged overnight work"),
    ("overnight", 20.0, "Alleged overnight work"),
    ("midnight", 20.0, "Late-night working hours"),
    ("under 10", 24.0, "Very young child alleged (under 10)"),
    ("8-year", 24.0, "Very young child alleged"),
    ("9-year", 24.0, "Very young child alleged"),
    ("10-year", 20.0, "Young child alleged"),
    ("young children", 18.0, "Multiple young children alleged"),
    ("multiple children", 16.0, "Multiple children allegedly affected"),
    ("no protective", 18.0, "Lack of protective equipment"),
    ("without safety", 18.0, "Missing safety equipment"),
    ("unpaid", 16.0, "Withheld or unpaid wages alleged"),
]

MEDIUM_RISK_RULES = [
    ("kiln", 14.0, "Brick kiln / dusty environment"),
    ("brick", 12.0, "Brick-making activity"),
    ("factory", 12.0, "Factory / industrial site"),
    ("workshop", 10.0, "Informal workshop"),
    ("construction", 14.0, "Construction labour"),
    ("pesticide", 16.0, "Agricultural chemical exposure"),
    ("heavy load", 14.0, "Heavy lifting / strenuous work"),
    ("heavy loads", 14.0, "Heavy lifting / strenuous work"),
    ("long hours", 13.0, "Extended working hours"),
    ("12 hours", 15.0, "Extended shift duration"),
    ("school hours", 14.0, "Potential disruption to schooling"),
    ("missing school", 14.0, "Potential disruption to schooling"),
    ("no school", 14.0, "Potential disruption to schooling"),
    ("tea stall", 8.0, "Commercial / food stall work"),
    ("restaurant", 9.0, "Hospitality / kitchen work"),
    ("hotel", 9.0, "Hospitality sector"),
    ("kitchen", 10.0, "Hot kitchen environment"),
    ("garage", 12.0, "Auto repair / mechanical hazards"),
    ("scrap", 12.0, "Scrap sorting / sharp debris hazard"),
    ("looms", 12.0, "Textile loom work"),
    ("garment", 11.0, "Garment production"),
    ("daily", 8.0, "Recurring daily activity"),
    ("every day", 10.0, "Recurring daily activity"),
]

CATEGORY_KEYWORDS = {
    "Industrial workplaces": [
        "factory", "kiln", "brick", "furnace", "welding", "loom", "textile",
        "garment", "chemical", "firecracker", "machinery", "manufacturing", "tannery", "glass",
    ],
    "Shops and commercial establishments": [
        "shop", "store", "market", "stall", "bazaar", "retail", "bakery",
        "warehouse", "delivery", "grocery", "vendor",
    ],
    "Hotels and restaurants": [
        "hotel", "restaurant", "dhaba", "cafe", "kitchen", "dishwashing",
        "catering", "tea", "waiter", "hospitality", "eatery",
    ],
    "Construction sites": [
        "construction", "scaffolding", "cement", "building", "site", "mason",
        "digging", "excavation", "concrete", "roadwork", "quarry",
    ],
    "Agricultural activities": [
        "farm", "agriculture", "agricultural", "harvest", "field", "pesticide",
        "cotton", "sugarcane", "crop", "livestock", "plantation",
    ],
    "Informal workplaces": [
        "garage", "mechanic", "scrap", "ragpicking", "recycling", "workshop",
        "domestic", "household", "begging", "street", "car wash", "carpet",
    ],
}


def find_cpp_binary() -> Path | None:
    for candidate in CPP_ENGINE_CANDIDATES:
        if candidate.exists() and candidate.is_file():
            return candidate
    return None


def get_engine_status() -> dict[str, Any]:
    if EXTERNAL_AI_ENDPOINT and EXTERNAL_AI_API_KEY:
        return {
            "engine_mode": "external_pretrained_api",
            "label": "External Pretrained AI API",
            "is_demo_mode": False,
            "model_version": EXTERNAL_AI_MODEL,
            "cpp_binary_found": find_cpp_binary() is not None,
        }
    binary = find_cpp_binary()
    if binary:
        return {
            "engine_mode": "cpp_engine",
            "label": "C++17 TF-IDF & Risk Engine (Local Demo Mode)",
            "is_demo_mode": True,
            "model_version": "childshield-cpp-tfidf-v1.0",
            "cpp_binary_found": True,
            "binary_path": str(binary),
        }
    return {
        "engine_mode": "python_fallback_demo",
        "label": "Local AI Demo Mode (Python Fallback — C++ source ready to compile)",
        "is_demo_mode": True,
        "model_version": "childshield-py-fallback-tfidf-v1.0",
        "cpp_binary_found": False,
    }


def _escape_tsv(value: Any) -> str:
    text = str(value or "")
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def _record_line(prefix: str, rec: dict[str, Any]) -> str:
    has_coords = rec.get("latitude") is not None and rec.get("longitude") is not None
    fields = [
        prefix,
        rec.get("report_id", ""),
        rec.get("title", ""),
        rec.get("description", ""),
        rec.get("labour_type", ""),
        rec.get("workplace_category", ""),
        rec.get("state", ""),
        rec.get("district", ""),
        rec.get("general_location", ""),
        rec.get("date_observed", ""),
        "1" if has_coords else "0",
        f"{rec['latitude']:.5f}" if has_coords else "",
        f"{rec['longitude']:.5f}" if has_coords else "",
        "1" if rec.get("has_evidence") else "0",
    ]
    return "\t".join(_escape_tsv(f) for f in fields)


def _run_cpp_engine(target: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any] | None:
    binary = find_cpp_binary()
    if not binary:
        return None
    lines = [_record_line("TARGET", target)]
    for ex in existing:
        lines.append(_record_line("EXISTING", ex))
    stdin_payload = "\n".join(lines) + "\n"
    try:
        proc = subprocess.run(
            [str(binary)],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        data = json.loads(proc.stdout.strip())
        data["engine_mode"] = "cpp_engine"
        data["is_demo_mode"] = True
        return data
    except Exception:
        return None


def _run_external_ai(target: dict[str, Any], base_analysis: dict[str, Any]) -> dict[str, Any] | None:
    if not (EXTERNAL_AI_ENDPOINT and EXTERNAL_AI_API_KEY):
        return None
    payload = json.dumps(
        {
            "model": EXTERNAL_AI_MODEL,
            "task": "child_labour_report_triage_assist",
            "report": {
                "title": target.get("title", ""),
                "description": target.get("description", ""),
                "workplace_category": target.get("workplace_category", ""),
                "district": target.get("district", ""),
                "state": target.get("state", ""),
            },
            "constraints": "Never state allegations as confirmed facts. Require human verification.",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        EXTERNAL_AI_ENDPOINT,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {EXTERNAL_AI_API_KEY}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            ext = json.loads(resp.read().decode("utf-8"))
        merged = dict(base_analysis)
        if ext.get("summary"):
            merged["summary"] = str(ext["summary"])
        if ext.get("suggested_priority") in {"High", "Medium", "Low"}:
            merged["suggested_priority"] = ext["suggested_priority"]
        merged["engine_mode"] = "external_pretrained_api"
        merged["model_version"] = str(ext.get("model_version", EXTERNAL_AI_MODEL))
        merged["is_demo_mode"] = False
        merged["requires_human_verification"] = True
        return merged
    except (urllib.error.URLError, TimeoutError, ValueError):
        return None


def _tokenize(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]{3,}", text.lower())
    return [w for w in words if w not in STOP_WORDS]


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = (
        math.sin(d_lat / 2.0) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(d_lon / 2.0) ** 2
    )
    return 6371.0 * (2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a)))


def _date_diff_days(iso_a: str, iso_b: str) -> float:
    try:
        da = datetime.strptime(iso_a[:10], "%Y-%m-%d")
        db = datetime.strptime(iso_b[:10], "%Y-%m-%d")
        return abs((da - db).days)
    except Exception:
        return 999.0


def _build_tfidf(tokens: list[str], idf: dict[str, float]) -> dict[str, float]:
    if not tokens:
        return {}
    tf: dict[str, float] = {}
    for t in tokens:
        tf[t] = tf.get(t, 0.0) + 1.0
    inv = 1.0 / len(tokens)
    return {t: (c * inv) * idf.get(t, 1.0) for t, c in tf.items()}


def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    dot = sum(v * b.get(k, 0.0) for k, v in a.items())
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _run_python_fallback(target: dict[str, Any], existing: list[dict[str, Any]]) -> dict[str, Any]:
    combined = " ".join([
        str(target.get("title", "")),
        str(target.get("description", "")),
        str(target.get("labour_type", "")),
        str(target.get("general_location", "")),
    ])
    lower_text = combined.lower()

    # Category prediction
    best_cat = target.get("workplace_category") or "Other suspected situations"
    best_hits = 0
    for cat, kws in CATEGORY_KEYWORDS.items():
        hits = sum(1 for kw in kws if kw in lower_text)
        if hits > best_hits:
            best_hits = hits
            best_cat = cat

    # Completeness
    completeness = 0.0
    if str(target.get("title", "")).strip():
        completeness += 0.12
    desc_len = len(str(target.get("description", "")).strip())
    if desc_len >= 60:
        completeness += 0.25
    elif desc_len >= 25:
        completeness += 0.14
    if str(target.get("labour_type", "")).strip():
        completeness += 0.10
    if str(target.get("workplace_category", "")).strip():
        completeness += 0.10
    if str(target.get("state", "")).strip() and str(target.get("district", "")).strip():
        completeness += 0.15
    if str(target.get("general_location", "")).strip():
        completeness += 0.10
    if str(target.get("date_observed", "")).strip():
        completeness += 0.08
    if target.get("has_evidence"):
        completeness += 0.10
    completeness = min(1.0, completeness)

    # Keyword & risk scoring
    score = 15.0
    keywords: set[str] = set()
    indicators: set[str] = set()
    factors: list[str] = []

    for phrase, weight, indicator in HIGH_RISK_RULES + MEDIUM_RISK_RULES:
        if phrase in lower_text:
            score += weight
            keywords.add(phrase)
            indicators.add(indicator)

    if best_cat in {"Industrial workplaces", "Construction sites"}:
        score += 10.0
        factors.append(f"Higher-risk sector classification ({best_cat})")
    if target.get("has_evidence"):
        score += 6.0
        factors.append("Supporting evidence attached for reviewer inspection")
    if completeness >= 0.75:
        score += 5.0
        factors.append(f"High report completeness ({int(completeness * 100)}%)")

    # TF-IDF duplicate detection
    target_tokens = _tokenize(combined)
    all_docs = [target_tokens] + [
        _tokenize(" ".join([
            str(e.get("title", "")),
            str(e.get("description", "")),
            str(e.get("labour_type", "")),
            str(e.get("general_location", "")),
        ]))
        for e in existing
    ]
    df: dict[str, int] = {}
    for doc in all_docs:
        for term in set(doc):
            df[term] = df.get(term, 0) + 1
    n_docs = len(all_docs)
    idf = {term: math.log((n_docs + 1.0) / (count + 1.0)) + 1.0 for term, count in df.items()}
    target_vec = _build_tfidf(target_tokens, idf)

    duplicates: list[dict[str, Any]] = []
    for idx, ex in enumerate(existing):
        if target.get("report_id") and ex.get("report_id") == target.get("report_id"):
            continue
        ex_vec = _build_tfidf(all_docs[idx + 1], idf)
        text_sim = _cosine(target_vec, ex_vec)
        cat_score = (
            1.0
            if target.get("workplace_category", "").lower() == ex.get("workplace_category", "").lower()
            and target.get("workplace_category")
            else 0.0
        )
        same_dist = (
            bool(target.get("district"))
            and target.get("district", "").lower() == ex.get("district", "").lower()
        )
        same_state = (
            bool(target.get("state"))
            and target.get("state", "").lower() == ex.get("state", "").lower()
        )

        geo_score = 0.0
        if (
            target.get("latitude") is not None
            and target.get("longitude") is not None
            and ex.get("latitude") is not None
            and ex.get("longitude") is not None
        ):
            dist_km = _haversine_km(
                float(target["latitude"]),
                float(target["longitude"]),
                float(ex["latitude"]),
                float(ex["longitude"]),
            )
            if dist_km <= 3.0:
                geo_score = 1.0
            elif dist_km <= 10.0:
                geo_score = 0.78
            elif dist_km <= 25.0:
                geo_score = 0.55
            elif same_dist:
                geo_score = 0.45
        elif same_dist and same_state:
            geo_score = 0.75
        elif same_state:
            geo_score = 0.30

        diff_days = _date_diff_days(str(target.get("date_observed", "")), str(ex.get("date_observed", "")))
        if diff_days <= 3:
            temp_score = 1.0
        elif diff_days <= 7:
            temp_score = 0.80
        elif diff_days <= 21:
            temp_score = 0.50
        elif diff_days <= 45:
            temp_score = 0.25
        else:
            temp_score = 0.0

        composite = 0.50 * text_sim + 0.20 * geo_score + 0.15 * cat_score + 0.15 * temp_score
        if composite >= 0.48 or (text_sim >= 0.42 and same_dist):
            reasons = []
            if text_sim >= 0.35:
                reasons.append("similar narrative")
            if cat_score > 0.5:
                reasons.append("same workplace category")
            if geo_score >= 0.5:
                reasons.append("nearby generalized area")
            if temp_score >= 0.5:
                reasons.append("overlapping observation dates")
            duplicates.append({
                "matched_report_id": str(ex.get("report_id", "")),
                "similarity_score": round(composite, 3),
                "text_similarity": round(text_sim, 3),
                "geo_proximity_score": round(geo_score, 3),
                "temporal_score": round(temp_score, 3),
                "category_score": round(cat_score, 1),
                "reason": ", ".join(reasons) or "multi-signal overlap",
            })

    duplicates.sort(key=lambda d: d["similarity_score"], reverse=True)
    duplicates = duplicates[:5]

    if duplicates:
        score += 12.0
        factors.append(f"Corroborated by {len(duplicates)} potentially related report(s)")

    priority_score = max(0.0, min(100.0, score))
    if priority_score >= 65.0:
        suggested_priority = "High"
    elif priority_score >= 38.0:
        suggested_priority = "Medium"
    else:
        suggested_priority = "Low"

    if indicators:
        factors.insert(0, f"{len(indicators)} risk indicator(s) detected in report text")
    if not factors:
        factors.append("Standard intake review required; no acute hazard keywords matched")

    conf = min(0.95, 0.52 + 0.25 * completeness + min(0.18, len(keywords) * 0.03))
    sorted_ind = sorted(indicators)
    sorted_kw = sorted(keywords)

    loc_parts = [p for p in [target.get("district"), target.get("state")] if p]
    loc_str = ", ".join(loc_parts) if loc_parts else "unspecified region"
    summary_parts = [
        f"Allegation submitted under '{best_cat}' in {loc_str}.",
        f"Suggested triage priority: {suggested_priority} (score {int(round(priority_score))}/100).",
    ]
    if sorted_ind:
        summary_parts.append(f"Key signals flagged for reviewer attention: {'; '.join(sorted_ind[:3])}.")
    if duplicates:
        summary_parts.append(f"{len(duplicates)} potentially related report(s) flagged for human comparison.")
    summary_parts.append("Manual authority verification is strictly required before any action or confirmation.")

    return {
        "predicted_category": best_cat,
        "suggested_priority": suggested_priority,
        "priority_score": round(priority_score, 1),
        "confidence_score": round(conf, 2),
        "completeness_score": round(completeness, 2),
        "extracted_keywords": sorted_kw,
        "risk_indicators": sorted_ind,
        "priority_factors": factors,
        "summary": " ".join(summary_parts),
        "duplicates": duplicates,
        "model_version": "childshield-py-fallback-tfidf-v1.0",
        "engine_mode": "python_fallback_demo",
        "is_demo_mode": True,
        "requires_human_verification": True,
    }


def analyze_report(target: dict[str, Any], existing_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Run report analysis via C++ binary (preferred) or Python fallback, plus optional external AI."""
    cpp_result = _run_cpp_engine(target, existing_reports)
    base_result = cpp_result if cpp_result is not None else _run_python_fallback(target, existing_reports)

    if EXTERNAL_AI_ENDPOINT and EXTERNAL_AI_API_KEY:
        ext_result = _run_external_ai(target, base_result)
        if ext_result is not None:
            return ext_result

    return base_result
