import json, time, pandas as pd, os
from typing import List, Dict, Any
from jinja2 import Template

HTML_TMPL = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Gmail Phishing Report</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 24px; }
    h1 { margin-bottom: 0; }
    .sub { color: #555; margin-top: 4px; }
    table { border-collapse: collapse; width: 100%; margin-top: 20px; }
    th, td { border: 1px solid #ddd; padding: 8px; vertical-align: top; }
    th { background: #f7f7f7; text-align: left; }
    .badge { padding: 2px 8px; border-radius: 12px; color: #fff; font-size: 12px; }
    .LOW { background: #7aa2f7; }
    .MED { background: #f9a825; }
    .HIGH { background: #ef5350; }
    .CRIT { background: #b71c1c; }
  </style>
</head>
<body>
  <h1>Gmail Phishing Report</h1>
  <div class="sub">Generated {{ ts }}</div>
  <table>
    <tr><th>Subject</th><th>From</th><th>Date</th><th>Score</th><th>Findings</th></tr>
    {% for m in messages %}
    <tr>
      <td>{{ m.subject }}</td>
      <td>{{ m.from_addr }}</td>
      <td>{{ m.date }}</td>
      <td><b>{{ m.score }}</b></td>
      <td>
        {% for f in m.findings %}
          <div><span class="badge {{ f.severity }}">{{ f.severity }}</span> <b>{{ f.title }}</b> — {{ f.details }}</div>
        {% endfor %}
      </td>
    </tr>
    {% endfor %}
  </table>
</body>
</html>
"""

def save_reports(rows: List[Dict[str,Any]], out_dir: str):
    os.makedirs(out_dir, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    # CSV / JSON
    df = pd.DataFrame(rows)
    csv_path = os.path.join(out_dir, f"report_{ts}.csv")
    json_path = os.path.join(out_dir, f"report_{ts}.json")
    df.to_csv(csv_path, index=False)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2, ensure_ascii=False)

    # HTML
    msgs = [{
        "subject": r.get("subject",""),
        "from_addr": r.get("from",""),
        "date": r.get("date",""),
        "score": r.get("score",0),
        "findings": r.get("findings",[])
    } for r in rows]
    html = Template(HTML_TMPL).render(messages=msgs, ts=ts)
    html_path = os.path.join(out_dir, f"report_{ts}.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)

    return csv_path, json_path, html_path
