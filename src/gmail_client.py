from __future__ import annotations
import os, pathlib, json, logging
from typing import Dict, Any, List, Optional
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]

def get_service(creds_path: str = "credentials.json", token_path: str = "token.json"):
    """Authorize user and return a Gmail API service client."""
    creds = None
    if os.path.exists(token_path):
        creds = Credentials.from_authorized_user_file(token_path, SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(creds_path, SCOPES)
            creds = flow.run_local_server(port=0)
        with open(token_path, "w") as f:
            f.write(creds.to_json())
    return build("gmail", "v1", credentials=creds)

def search_messages(service, query: str, max_results: int = 200) -> List[str]:
    """Return a list of message IDs matching the Gmail search query."""
    msgs = []
    page_token = None
    while True:
        resp = service.users().messages().list(userId="me", q=query, pageToken=page_token, maxResults=100).execute()
        for m in resp.get("messages", []):
            msgs.append(m["id"])
            if len(msgs) >= max_results:
                return msgs
        page_token = resp.get("nextPageToken")
        if not page_token:
            break
    return msgs

def get_message_raw(service, msg_id: str) -> Dict[str, Any]:
    """Get a single message with RAW format (base64url)."""
    return service.users().messages().get(userId="me", id=msg_id, format="raw").execute()

def get_message_metadata(service, msg_id: str) -> Dict[str, Any]:
    """Get selected metadata headers quickly (no payload)."""
    return service.users().messages().get(
        userId="me", id=msg_id, format="metadata",
        metadataHeaders=["From","To","Subject","Date","Reply-To","Return-Path","Authentication-Results"]
    ).execute()
