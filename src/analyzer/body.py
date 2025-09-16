import re
from typing import List, Tuple
from .rules import Scorecard
from ..utils import KEYWORDS

def analyze_body_text(texts: List[str]) -> Scorecard:
    sc = Scorecard()
    blob = " ".join(t.lower() for t in texts)
    for kw in KEYWORDS:
        if kw in blob:
            sc.add("LOW","BODY_KEYWORD","Suspicious wording", f"Found phrase '{kw}'", 8)
    # Ask for credentials or MFA
    if re.search(r"(enter|type|provide)\s+(your\s+)?(password|passcode|otp|verification code)", blob):
        sc.add("HIGH","BODY_CRED_REQUEST","Asks for credentials", "Email asks for password/OTP", 60)
    # Threat/urgency combo
    if re.search(r"(urgent|immediately|action required|final notice).*(account|login|verify)", blob):
        sc.add("MED","BODY_URGENCY","Urgent language", "Urgent + account action", 25)
    return sc
