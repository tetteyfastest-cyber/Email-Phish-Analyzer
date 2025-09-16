import base64, datetime as dt, re, quopri
from email import message_from_bytes
from email.header import decode_header, make_header
from typing import Dict, Any, List, Tuple, Optional
import tldextract

B64URL_TRANSLATION = bytes.maketrans(b'-_', b'+/')

def b64url_decode(data: str) -> bytes:
    """Decode base64url string to bytes (Gmail RAW format)."""
    padding = '=' * ((4 - len(data) % 4) % 4)
    return base64.b64decode((data + padding).translate(B64URL_TRANSLATION))

def parse_raw_message(raw_b64: str):
    """Return (email.message.Message, raw_bytes)."""
    raw_bytes = b64url_decode(raw_b64)
    msg = message_from_bytes(raw_bytes)
    return msg, raw_bytes

def get_header(msg, name: str) -> str:
    val = msg.get(name, '')
    try:
        return str(make_header(decode_header(val)))
    except Exception:
        return val

def walk_parts(msg) -> List[Tuple[str, bytes]]:
    """Yield (mime_type, payload_bytes) for each part including text/plain and text/html."""
    parts = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype.startswith("text/") or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                parts.append((ctype, payload))
    else:
        ctype = msg.get_content_type()
        payload = msg.get_payload(decode=True) or b""
        parts.append((ctype, payload))
    return parts

RISK = {
    "LOW": 10,
    "MED": 40,
    "HIGH": 80,
    "CRIT": 100
}

SHORTENERS = {"bit.ly","tinyurl.com","t.co","goo.gl","owl.ly","buff.ly","rebrand.ly","is.gd","cutt.ly","lnkd.in","rb.gy"}

SUSPICIOUS_TLDS = {".zip",".mov",".xyz",".click",".country",".top",".work",".link",".bar",".gq",".tk",".ml",".cf",".ga",".wang",".rest",".quest",".surf",".luxe",".support",".live",".fun"}

def domain_of(email_or_url: str) -> str:
    """Extract registrable domain from email address or URL or hostname."""
    if '@' in email_or_url:
        host = email_or_url.split('@',1)[1]
    else:
        host = email_or_url
    if '://' in host:
        host = re.split(r'://', host, 1)[1]
    host = host.split('/')[0].split(':')[0]
    ext = tldextract.extract(host)
    if not ext.registered_domain:
        return host.lower()
    return ext.registered_domain.lower()

def has_punycode(host: str) -> bool:
    return host.lower().startswith("xn--")

def looks_like_ip(host: str) -> bool:
    return bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))

KEYWORDS = [
    "verify your account", "suspended", "unusual activity", "reset your password",
    "unlock your account", "urgent action", "confirm your identity",
    "gift card", "bitcoin", "wire transfer", "invoice due", "past due",
    "credential", "login now", "click below to login", "update payment"
]
