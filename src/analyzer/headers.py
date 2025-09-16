from typing import Dict, Any, Tuple
import re
from .rules import Scorecard

AUTH_REGEX = re.compile(r"(spf|dkim|dmarc)=([a-zA-Z0-9_-]+)", re.IGNORECASE)

def analyze_headers(meta_headers: Dict[str,str]) -> Scorecard:
    sc = Scorecard()
    auth = meta_headers.get("Authentication-Results","")
    for mech, result in AUTH_REGEX.findall(auth):
        m = mech.lower(); r = result.lower()
        if m=="spf" and r not in {"pass","neutral"}:
            sc.add("HIGH","HDR_SPF_FAIL","SPF failed", f"Authentication-Results shows spf={r}", 40)
        if m=="dkim" and r not in {"pass","neutral"}:
            sc.add("HIGH","HDR_DKIM_FAIL","DKIM failed", f"Authentication-Results shows dkim={r}", 40)
        if m=="dmarc" and r not in {"pass","bestguesspass","quarantine","none"}:
            sc.add("HIGH","HDR_DMARC_FAIL","DMARC failed", f"Authentication-Results shows dmarc={r}", 40)

    frm = meta_headers.get("From","")
    rtp = meta_headers.get("Return-Path","")
    rto = meta_headers.get("Reply-To","")
    # Flag mismatched Return-Path or Reply-To domains
    def dom(addr: str) -> str:
        m = re.search(r'@([A-Za-z0-9._\-]+\.[A-Za-z]{2,})', addr)
        return m.group(1).lower() if m else ""
    from_dom, rp_dom, rt_dom = dom(frm), dom(rtp), dom(rto)
    if rp_dom and from_dom and rp_dom != from_dom:
        sc.add("MED","HDR_RETURN_PATH_MISMATCH","Return-Path differs from From domain", f"From={from_dom}, Return-Path={rp_dom}", 25)
    if rt_dom and from_dom and rt_dom != from_dom:
        sc.add("MED","HDR_REPLYTO_MISMATCH","Reply-To differs from From domain", f"From={from_dom}, Reply-To={rt_dom}", 20)
    return sc
