import base64
import os
from datetime import datetime, timedelta
from urllib.parse import quote

import httpx

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_SCOPES = "openid email https://www.googleapis.com/auth/gmail.readonly"
MICROSOFT_AUTH_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
MICROSOFT_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
MICROSOFT_SCOPES = "openid profile email offline_access Mail.Read"


def provider_redirect_uri(provider: str) -> str:
    configured = os.getenv("SPAM_GUARD_OAUTH_REDIRECT_URI")
    if configured:
        return configured.replace("{provider}", provider)
    return f"http://localhost:8000/api/email/callback/{provider}"


def authorization_url(provider: str, state: str) -> str:
    if provider == "gmail":
        client_id = os.getenv("GOOGLE_CLIENT_ID")
        if not client_id:
            raise RuntimeError("GOOGLE_CLIENT_ID is not configured")
        params = (
            f"client_id={quote(client_id)}"
            f"&redirect_uri={quote(provider_redirect_uri(provider))}"
            f"&response_type=code"
            f"&scope={quote(GOOGLE_SCOPES)}"
            f"&access_type=offline"
            f"&include_granted_scopes=true"
            f"&prompt=consent"
            f"&state={quote(state)}"
        )
        return f"{GOOGLE_AUTH_URL}?{params}"

    if provider == "microsoft":
        client_id = os.getenv("MICROSOFT_CLIENT_ID")
        if not client_id:
            raise RuntimeError("MICROSOFT_CLIENT_ID is not configured")
        params = (
            f"client_id={quote(client_id)}"
            f"&redirect_uri={quote(provider_redirect_uri(provider))}"
            f"&response_type=code"
            f"&scope={quote(MICROSOFT_SCOPES)}"
            f"&response_mode=query"
            f"&state={quote(state)}"
        )
        return f"{MICROSOFT_AUTH_URL}?{params}"

    raise ValueError("Unsupported email provider")


async def exchange_code(provider: str, code: str) -> dict:
    if provider == "gmail":
        client_id = os.getenv("GOOGLE_CLIENT_ID")
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
        token_url = GOOGLE_TOKEN_URL
    else:
        client_id = os.getenv("MICROSOFT_CLIENT_ID")
        client_secret = os.getenv("MICROSOFT_CLIENT_SECRET")
        token_url = MICROSOFT_TOKEN_URL

    if not client_id or not client_secret:
        raise RuntimeError(f"{provider} OAuth credentials are not configured")

    data = {
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": provider_redirect_uri(provider),
    }
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(token_url, data=data)
    response.raise_for_status()
    return response.json()


async def refresh_access_token(provider: str, refresh_token: str) -> dict:
    if provider == "gmail":
        client_id = os.getenv("GOOGLE_CLIENT_ID")
        client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
        token_url = GOOGLE_TOKEN_URL
    else:
        client_id = os.getenv("MICROSOFT_CLIENT_ID")
        client_secret = os.getenv("MICROSOFT_CLIENT_SECRET")
        token_url = MICROSOFT_TOKEN_URL

    data = {
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }
    async with httpx.AsyncClient(timeout=20) as client:
        response = await client.post(token_url, data=data)
    response.raise_for_status()
    return response.json()


async def fetch_gmail_messages(access_token: str, max_results: int = 25) -> list[dict]:
    headers = {"Authorization": f"Bearer {access_token}"}
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.get(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages",
            headers=headers,
            params={"maxResults": max_results, "q": "newer_than:7d"},
        )
        response.raise_for_status()
        message_ids = [item["id"] for item in response.json().get("messages", [])]
        messages = []
        for message_id in message_ids:
            detail = await client.get(
                f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{message_id}",
                headers=headers,
                params={"format": "full"},
            )
            detail.raise_for_status()
            messages.append(detail.json())
    return messages


def gmail_headers(message: dict) -> dict:
    return {
        item.get("name", "").lower(): item.get("value", "")
        for item in message.get("payload", {}).get("headers", [])
    }


def gmail_body(message: dict) -> str:
    payload = message.get("payload", {})

    def walk(part: dict) -> str:
        mime_type = part.get("mimeType", "")
        body = part.get("body", {})
        if mime_type == "text/plain" and body.get("data"):
            return base64.urlsafe_b64decode(body["data"]).decode("utf-8", errors="replace")
        chunks = [walk(child) for child in part.get("parts", [])]
        return "\n".join(chunk for chunk in chunks if chunk)

    body = walk(payload)
    if body:
        return body
    data = payload.get("body", {}).get("data")
    return base64.urlsafe_b64decode(data).decode("utf-8", errors="replace") if data else ""


async def fetch_microsoft_messages(access_token: str, max_results: int = 25) -> list[dict]:
    headers = {"Authorization": f"Bearer {access_token}"}
    async with httpx.AsyncClient(timeout=30) as client:
        response = await client.get(
            "https://graph.microsoft.com/v1.0/me/messages",
            headers=headers,
            params={"$top": max_results, "$orderby": "receivedDateTime desc"},
        )
        response.raise_for_status()
        return response.json().get("value", [])


def microsoft_sender(message: dict) -> tuple[str, str]:
    sender = message.get("from", {}).get("emailAddress", {})
    return sender.get("address", ""), sender.get("name", "")


def normalize_expiry(token_response: dict) -> datetime | None:
    expires_in = token_response.get("expires_in")
    if not expires_in:
        return None
    return datetime.utcnow() + timedelta(seconds=int(expires_in))
