# Gmail Phishing Analyzer (Beginner Friendly)

This is a **free** Python project you can run locally in **Visual Studio Code** to automatically fetch recent emails from your Gmail inbox and analyze them for phishing indicators.

> You will **not** send any emails. You will only **read** your own Gmail inbox using Google's official API and make a simple risk report (CSV/JSON/HTML).

## What it does
- Connects to your Gmail using **OAuth** (you sign in once; a `token.json` is stored locally).
- Downloads recent emails (you control the date range) and parses:
  - **Headers**: SPF/DKIM/DMARC results, Reply-To vs From mismatches, Return-Path domain, etc.
  - **Links**: suspicious domains, IP‑in‑URL, mismatched display text vs link, shortened URLs, Punycode.
  - **Body text**: urgent language, credential-stealing phrases, fake "account suspended" wording.
  - **Attachments**: risky file types; computes SHA256 hashes to check reputation (optional).
- Scores each email with a transparent rule-based system.
- Saves a CSV and JSON report in `reports/` and a beginner-friendly HTML report.

## One-time setup (quick)
1. Install Python 3.10+ and **VS Code** with the Python extension.
2. In **Google Cloud Console**: create a project, enable **Gmail API**, configure OAuth (External, Testing), add yourself as a test user.
3. Create **OAuth Client ID** of type **Desktop app**, download the credentials file and save it as `credentials.json` in this folder.
4. Open a terminal in this folder and run:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate   # Windows
   # or
   source .venv/bin/activate  # macOS/Linux

   pip install -r requirements.txt
   ```
5. First run (to authorize):
   ```bash
   python -m src.main --days 7
   ```
   A browser window opens — sign into the Gmail account you want to analyze. A `token.json` appears next to `credentials.json` after success.

## Run it again anytime
```bash
python -m src.main --days 14 --max 100
```
Reports are saved under `reports/` with a timestamp.

## Optional threat checks (free)
- **URLhaus** (abuse.ch) URL reputation check (no key needed).
- **MalwareBazaar** (abuse.ch) hash reputation of attachments (no key needed).
- **(Optional)** Google **Safe Browsing** (free quota) if you add an API key in `config.yaml`.

## Project structure
```
phish-analyst/
  credentials.json         # <-- you add this (Google OAuth Desktop credentials)
  token.json               # <-- created after first auth
  config.yaml
  requirements.txt
  src/
    main.py
    gmail_client.py
    reporting.py
    utils.py
    analyzer/
      __init__.py
      rules.py
      headers.py
      urls.py
      body.py
      attachments.py
  reports/                 # CSV/JSON/HTML results go here
  scripts/
    reset_auth.py          # delete token.json if you want to re-authorize
  README.md
```
