"""Central configuration for CHILDSHIELD."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = BASE_DIR / "uploads"
DB_PATH = DATA_DIR / "childshield.db"
TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
STATIC_DIR = Path(__file__).resolve().parent / "static"

# C++ engine executable candidates
CPP_ENGINE_CANDIDATES = [
    BASE_DIR / "cpp_engine" / "build" / "childshield_engine.exe",
    BASE_DIR / "cpp_engine" / "build" / "Release" / "childshield_engine.exe",
    BASE_DIR / "cpp_engine" / "build" / "childshield_engine",
]

# Secret key for HMAC-signed session cookies (env override recommended in production)
_SECRET_FILE = DATA_DIR / ".session_secret"


def _load_or_create_secret() -> str:
    env_secret = os.environ.get("CHILDSHIELD_SECRET_KEY")
    if env_secret and len(env_secret) >= 16:
        return env_secret
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if _SECRET_FILE.exists():
        return _SECRET_FILE.read_text(encoding="utf-8").strip()
    generated = secrets.token_hex(32)
    _SECRET_FILE.write_text(generated, encoding="utf-8")
    return generated


SECRET_KEY = _load_or_create_secret()
SESSION_COOKIE_NAME = "childshield_session"
SESSION_MAX_AGE_SECONDS = 60 * 60 * 12  # 12 hours

# Upload restrictions for evidence security
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_UPLOAD_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".pdf", ".txt"}
ALLOWED_UPLOAD_MIMES = {
    "image/png",
    "image/jpeg",
    "image/webp",
    "application/pdf",
    "text/plain",
}

# Optional external pretrained AI API hook (disabled by default — never faked)
EXTERNAL_AI_ENDPOINT = os.environ.get("CHILDSHIELD_AI_ENDPOINT", "").strip()
EXTERNAL_AI_API_KEY = os.environ.get("CHILDSHIELD_AI_API_KEY", "").strip()
EXTERNAL_AI_MODEL = os.environ.get("CHILDSHIELD_AI_MODEL", "pretrained-external").strip()

# Demonstration mode banner & labelling
DEMO_MODE = os.environ.get("CHILDSHIELD_DEMO_MODE", "1") != "0"

# Allowed case status transitions
CASE_STATUSES = [
    "Submitted",
    "Under Review",
    "Verification in Progress",
    "Action Initiated",
    "Resolved",
    "Closed",
]

PRIORITIES = ["High", "Medium", "Low"]
ROLES = ["citizen", "authority", "ngo", "admin"]

# Generalized state/district center coordinates (privacy-preserving; never exact addresses)
DISTRICT_COORDS: dict[tuple[str, str], tuple[float, float]] = {
    ("Maharashtra", "Mumbai Suburban"): (19.1136, 72.8697),
    ("Maharashtra", "Pune"): (18.5204, 73.8567),
    ("Maharashtra", "Nagpur"): (21.1458, 79.0882),
    ("Maharashtra", "Surat Rural"): (21.1702, 72.8311),
    ("Tamil Nadu", "Chennai"): (13.0827, 80.2707),
    ("Tamil Nadu", "Coimbatore"): (11.0168, 76.9558),
    ("Tamil Nadu", "Virudhunagar"): (9.5872, 77.9514),
    ("Tamil Nadu", "Tiruppur"): (11.1085, 77.3411),
    ("Delhi", "North East Delhi"): (28.7041, 77.2690),
    ("Delhi", "South Delhi"): (28.5355, 77.2090),
    ("Uttar Pradesh", "Varanasi"): (25.3176, 82.9739),
    ("Uttar Pradesh", "Agra"): (27.1767, 78.0081),
    ("Uttar Pradesh", "Kanpur Nagar"): (26.4499, 80.3319),
    ("Gujarat", "Surat"): (21.1702, 72.8311),
    ("Gujarat", "Ahmedabad"): (23.0225, 72.5714),
    ("Karnataka", "Bengaluru Urban"): (12.9716, 77.5946),
    ("West Bengal", "Kolkata"): (22.5726, 88.3639),
    ("West Bengal", "Howrah"): (22.5958, 88.2636),
    ("Rajasthan", "Jaipur"): (26.9124, 75.7873),
    ("Telangana", "Hyderabad"): (17.3850, 78.4867),
    ("Bihar", "Patna"): (25.5941, 85.1376),
    ("Odisha", "Khordha"): (20.1820, 85.6200),
}

DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
