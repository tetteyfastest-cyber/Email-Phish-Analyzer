import os, hashlib, requests
from typing import List, Dict, Any, Tuple
from .rules import Scorecard

RISKY_EXT = {".exe",".scr",".js",".vbs",".jar",".bat",".cmd",".ps1",".msi",".msp",".iso",".img",".lnk",".hta",
             ".docm",".xlsm",".pptm",".dotm",".xltm",".ppam",".ppsm",".slk",".chm",".ace",".7z",".zip"}

def sha256_bytes(b: bytes) -> str:
    h = hashlib.sha256(); h.update(b); return h.hexdigest()

def analyze_attachments(parts: list, enable_malwarebazaar=True) -> Tuple[Scorecard, List[Dict[str,Any]]]:
    sc = Scorecard()
    rows = []
    # Gmail attachments are usually separate fetches; we hash any sizeable inline payloads here as a simple demo.
    for ctype, payload in parts:
        if not payload or len(payload) < 200:
            continue
        h = sha256_bytes(payload)
        hit = None
        if enable_malwarebazaar:
            try:
                r = requests.post("https://mb-api.abuse.ch/api/v1/", data={"query":"get_info","hash":h}, timeout=10)
                j = r.json()
                if j.get("query_status")=="ok" and j.get("data"):
                    hit = "known"
                    sc.add("CRIT","ATT_MB_HIT","Attachment hash known to MalwareBazaar", h[:16], 100)
            except Exception:
                pass
        rows.append({"sha256": h, "ctype": ctype, "malwarebazaar": hit})
    return sc, rows
