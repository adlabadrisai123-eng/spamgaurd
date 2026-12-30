import json
import asyncio
import os
import re
import logging
from datetime import datetime

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from sqlalchemy import text

from app.database import SessionLocal, get_db, init_db
from app.detection import Detector
from app.integrations import (
    authorization_url,
    exchange_code,
    fetch_gmail_messages,
    fetch_microsoft_messages,
    gmail_body,
    gmail_headers,
    microsoft_sender,
    normalize_expiry,
    refresh_access_token,
)
from app.models import Analysis, EmailConnection, Notification, ScannedMessage, Setting, User
from app.schemas import (
    ChatRequest,
    EmailRequest,
    IncomingSmsRequest,
    LoginRequest,
    RegisterRequest,
    SettingsRequest,
    SmsRequest,
)
from app.security import (
    create_oauth_state,
    create_token,
    decode_oauth_state,
    decode_token,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
)

is_production = os.getenv("SPAM_GUARD_ENV", "development").lower() == "production"
app = FastAPI(
    title="AI Spam & Phishing Detection API",
    version="1.0",
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else "/openapi.json",
)
allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "SPAM_GUARD_ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:5174,http://127.0.0.1:5174",
    ).split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if os.getenv("SPAM_GUARD_ENV", "development").lower() == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


try:
    detector = Detector()
except FileNotFoundError:
    detector = None

init_db()


@app.on_event("startup")
def startup() -> None:
    init_db()
    if os.getenv("SPAM_GUARD_EMAIL_MONITORING", "false").lower() == "true":
        asyncio.create_task(email_monitor_loop())


@app.get("/health")
def health():
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        database_status = "ok"
    except Exception:
        database_status = "unavailable"
    finally:
        db.close()
    return {
        "status": "ok",
        "database": database_status,
        "model": "ok" if detector is not None else "unavailable",
    }


async def email_monitor_loop() -> None:
    interval = max(60, int(os.getenv("SPAM_GUARD_EMAIL_POLL_SECONDS", "300")))
    while True:
        db = SessionLocal()
        try:
            connections = db.query(EmailConnection).all()
            for connection in connections:
                await sync_email_connection(connection, db)
        except Exception as exc:
            logging.exception("Email monitoring cycle failed: %s", exc)
        finally:
            db.close()
        await asyncio.sleep(interval)


def current_user(authorization: str | None = Header(default=None), db: Session = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        user_id = decode_token(authorization.removeprefix("Bearer "))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return user


async def provider_account_email(provider: str, access_token: str) -> str:
    headers = {"Authorization": f"Bearer {access_token}"}
    async with httpx.AsyncClient(timeout=20) as client:
        if provider == "gmail":
            response = await client.get(
                "https://gmail.googleapis.com/gmail/v1/users/me/profile",
                headers=headers,
            )
        else:
            response = await client.get("https://graph.microsoft.com/v1.0/me", headers=headers)
    response.raise_for_status()
    data = response.json()
    return data.get("emailAddress") or data.get("mail") or data.get("userPrincipalName") or ""


async def valid_access_token(connection: EmailConnection) -> str:
    access_token = decrypt_secret(connection.access_token)
    if connection.expires_at and connection.expires_at <= datetime.utcnow():
        if not connection.refresh_token:
            raise HTTPException(status_code=401, detail="Email connection expired; reconnect the account")
        refreshed = await refresh_access_token(
            connection.provider,
            decrypt_secret(connection.refresh_token),
        )
        access_token = refreshed["access_token"]
        connection.access_token = encrypt_secret(access_token)
        connection.expires_at = normalize_expiry(refreshed)
        if refreshed.get("refresh_token"):
            connection.refresh_token = encrypt_secret(refreshed["refresh_token"])
    return access_token


def serialize_email_connection(connection: EmailConnection) -> dict:
    return {
        "id": connection.id,
        "provider": connection.provider,
        "account_email": connection.account_email,
        "connected_at": connection.connected_at.isoformat(),
        "last_synced_at": connection.last_synced_at.isoformat() if connection.last_synced_at else None,
    }


async def sync_email_connection(connection: EmailConnection, db: Session) -> int:
    if detector is None:
        raise HTTPException(status_code=503, detail="Trained model is unavailable")

    access_token = await valid_access_token(connection)
    messages = (
        await fetch_gmail_messages(access_token)
        if connection.provider == "gmail"
        else await fetch_microsoft_messages(access_token)
    )
    scanned = 0
    for message in messages:
        external_id = str(message.get("id", ""))
        if not external_id:
            continue
        existing = db.query(ScannedMessage).filter(
            ScannedMessage.user_id == connection.user_id,
            ScannedMessage.provider == connection.provider,
            ScannedMessage.external_message_id == external_id,
        ).first()
        if existing:
            continue

        if connection.provider == "gmail":
            headers = gmail_headers(message)
            sender = headers.get("from", "")
            subject = headers.get("subject", "")
            body = gmail_body(message)
        else:
            sender_address, sender_name = microsoft_sender(message)
            sender = f"{sender_name} <{sender_address}>".strip()
            subject = message.get("subject", "") or ""
            body_content = message.get("body", {}) or {}
            body = body_content.get("content", "") or ""
            if body_content.get("contentType", "").lower() == "html":
                body = re.sub(r"<[^>]+>", " ", body)

        if not body.strip():
            continue
        result = detector.predict(body, sender, subject)
        owner = db.get(User, connection.user_id)
        row = save_analysis(db, owner, "Email", sender, subject, body, result)
        db.add(ScannedMessage(
            user_id=connection.user_id,
            provider=connection.provider,
            external_message_id=external_id,
            analysis_id=row.id,
        ))
        db.flush()
        if result["classification"] in ("spam", "phishing"):
            db.add(Notification(
                user_id=connection.user_id,
                analysis_id=row.id,
                title=f"Possible {result['classification']} detected",
                message=f"An incoming email was classified as {result['classification']}.",
            ))
        scanned += 1

    connection.last_synced_at = datetime.utcnow()
    db.commit()
    return scanned


@app.get("/api/email/providers")
def email_providers():
    return [
        {
            "id": "gmail",
            "name": "Gmail",
            "configured": bool(os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET")),
            "scope": "gmail.readonly",
        },
        {
            "id": "microsoft",
            "name": "Microsoft Outlook",
            "configured": bool(os.getenv("MICROSOFT_CLIENT_ID") and os.getenv("MICROSOFT_CLIENT_SECRET")),
            "scope": "Mail.Read",
        },
    ]


@app.get("/api/email/connections")
def email_connections(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(EmailConnection).filter(EmailConnection.user_id == user.id).all()
    return [serialize_email_connection(row) for row in rows]


@app.post("/api/email/connect/{provider}")
def connect_email(
    provider: str,
    user: User = Depends(current_user),
):
    if provider not in ("gmail", "microsoft"):
        raise HTTPException(status_code=404, detail="Unsupported email provider")
    try:
        return {"authorization_url": authorization_url(provider, create_oauth_state(user.id, provider))}
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/email/callback/{provider}")
async def email_callback(
    provider: str,
    code: str = Query(default=""),
    state: str = Query(default=""),
    error: str = Query(default=""),
    db: Session = Depends(get_db),
):
    frontend = os.getenv("SPAM_GUARD_FRONTEND_URL", "http://localhost:5173")
    if provider not in ("gmail", "microsoft"):
        raise HTTPException(status_code=404, detail="Unsupported email provider")
    if error:
        return RedirectResponse(f"{frontend}/?email_error={error}")
    try:
        user_id = decode_oauth_state(state, provider)
        tokens = await exchange_code(provider, code)
        access_token = tokens["access_token"]
        account_email = await provider_account_email(provider, access_token)
        connection = db.query(EmailConnection).filter(
            EmailConnection.user_id == user_id,
            EmailConnection.provider == provider,
        ).first()
        if connection is None:
            connection = EmailConnection(
                user_id=user_id,
                provider=provider,
                account_email=account_email,
            )
            db.add(connection)
        connection.account_email = account_email
        connection.access_token = encrypt_secret(access_token)
        if tokens.get("refresh_token"):
            connection.refresh_token = encrypt_secret(tokens["refresh_token"])
        connection.expires_at = normalize_expiry(tokens)
        db.commit()
        return RedirectResponse(f"{frontend}/?email_connected={provider}")
    except (ValueError, KeyError, httpx.HTTPError) as exc:
        return RedirectResponse(f"{frontend}/?email_error=authorization_failed")


@app.delete("/api/email/connections/{provider}")
def disconnect_email(
    provider: str,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    connection = db.query(EmailConnection).filter(
        EmailConnection.user_id == user.id,
        EmailConnection.provider == provider,
    ).first()
    if not connection:
        raise HTTPException(status_code=404, detail="Email connection not found")
    db.delete(connection)
    db.commit()
    return {"disconnected": True}


@app.post("/api/email/sync")
async def sync_email(
    provider: str | None = None,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    query = db.query(EmailConnection).filter(EmailConnection.user_id == user.id)
    if provider:
        query = query.filter(EmailConnection.provider == provider)
    connections = query.all()
    results = []
    for connection in connections:
        results.append({
            "provider": connection.provider,
            "scanned": await sync_email_connection(connection, db),
        })
    return {"connections": results}


@app.get("/api/notifications")
def notifications(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Notification).filter(Notification.user_id == user.id).order_by(Notification.created_at.desc()).all()
    return [{
        "id": row.id,
        "analysis_id": row.analysis_id,
        "title": row.title,
        "message": row.message,
        "is_read": row.is_read,
        "created_at": row.created_at.isoformat(),
    } for row in rows]


@app.post("/api/auth/register")
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == payload.email.lower()).first():
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(email=payload.email.lower(), password_hash=hash_password(payload.password))
    db.add(user)
    db.flush()
    db.add(Setting(user_id=user.id))
    db.commit()
    db.refresh(user)
    return {"id": user.id, "email": user.email, "role": user.role, "token": create_token(user.id)}


@app.post("/api/auth/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"id": user.id, "email": user.email, "role": user.role, "token": create_token(user.id)}


def save_analysis(
    db: Session,
    user: User,
    message_type: str,
    sender: str | None,
    subject: str | None,
    message: str,
    result: dict,
) -> Analysis:
    settings = db.query(Setting).filter(Setting.user_id == user.id).first()
    if not settings:
        settings = Setting(user_id=user.id)
        db.add(settings)
        db.flush()
    content = message if settings.content_retention_enabled else None
    if not settings.history_enabled:
        return Analysis(
            id=0,
            user_id=user.id,
            message_type=message_type,
            sender=sender,
            subject=subject,
            message_content=None,
            classification=result["classification"],
            confidence=result["confidence"],
            risk_level=result["risk_level"],
            explanation=result["explanation"],
            details_json=json.dumps(result["details"]),
        )

    row = Analysis(
        user_id=user.id,
        message_type=message_type,
        sender=sender,
        subject=subject,
        message_content=content,
        classification=result["classification"],
        confidence=result["confidence"],
        risk_level=result["risk_level"],
        explanation=result["explanation"],
        details_json=json.dumps(result["details"]),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def settings_for(user: User, db: Session) -> Setting:
    settings = db.query(Setting).filter(Setting.user_id == user.id).first()
    if not settings:
        settings = Setting(user_id=user.id)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


def serialize_analysis(row: Analysis) -> dict:
    return {
        "id": row.id,
        "message_type": row.message_type,
        "sender": row.sender,
        "subject": row.subject,
        "classification": row.classification,
        "confidence": row.confidence,
        "risk_level": row.risk_level,
        "explanation": row.explanation,
        "details": json.loads(row.details_json),
        "created_at": row.created_at.isoformat(),
    }


@app.post("/api/analyze/sms")
def analyze_sms(payload: SmsRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if detector is None:
        raise HTTPException(status_code=503, detail="Trained model is unavailable")
    settings = settings_for(user, db)
    result = detector.predict(
        payload.message,
        risk_sensitivity=settings.risk_sensitivity,
        classification_threshold=settings.classification_threshold,
    )
    row = save_analysis(db, user, "SMS", None, None, payload.message, result)
    return {"id": row.id, **result}


def chat_reply(message: str) -> tuple[str, dict | None]:
    text = message.strip()
    lower = text.lower()
    analyze_match = re.match(r"^(?:analyze|check|is this spam|is this phishing)\s*:?\s*(.+)$", lower, re.I)
    has_explicit_check = analyze_match is not None
    has_message_signals = bool(
        re.search(r"https?://|www\.|otp|password|verify account|account suspended|urgent", lower)
    )

    if has_explicit_check:
        text = re.match(r"^(?:analyze|check|is this spam|is this phishing)\s*:?\s*(.+)$", text, re.I).group(1)

    if has_explicit_check or has_message_signals:
        if detector is None:
            raise HTTPException(status_code=503, detail="Trained model is unavailable")
        result = detector.predict(text)
        classification = result["classification"].upper()
        reply = (
            f"The detector classified this as **{classification}** "
            f"with {round(result['confidence'] * 100)}% confidence. "
            f"{result['explanation']} "
        )
        if result["classification"] in ("spam", "phishing"):
            reply += "Do not reply, click links, or share passwords, OTPs, or payment details."
        else:
            reply += "It still helps to verify unexpected requests through a trusted contact channel."
        return reply, result

    if "phishing" in lower:
        return (
            "Phishing is a deceptive message that tries to steal credentials or money. "
            "Check the sender, avoid urgent links, and verify requests using a trusted channel.",
            None,
        )
    if "spam" in lower:
        return (
            "Spam is unwanted or unsolicited content. SpamGuard's SMS-trained model looks for "
            "text patterns associated with spam and combines those predictions with phishing-risk rules.",
            None,
        )
    if "model" in lower or "accuracy" in lower:
        return (
            "The detector uses a saved SMS TF-IDF and MultinomialNB pipeline. "
            "It returns ham, spam, or rule-assisted phishing analysis, so it should support—not replace—human judgment.",
            None,
        )
    if any(word in lower for word in ("hello", "hi", "hey")):
        return (
            "Hello! Paste a message after 'Analyze:' or 'Check:' and I will use the trained detector "
            "and security rules to assess it.",
            None,
        )
    return (
        "I can explain spam and phishing risks or analyze a message. "
        "Try: `Analyze: Your bank account is suspended. Verify now: https://example.test`",
        None,
    )


@app.post("/api/chat")
def chat(payload: ChatRequest, user: User = Depends(current_user)):
    if not payload.message.strip():
        raise HTTPException(status_code=422, detail="Message cannot be empty")
    reply, analysis = chat_reply(payload.message)
    return {"reply": reply, "analysis": analysis}


@app.post("/api/sms/incoming")
def incoming_sms(
    payload: IncomingSmsRequest,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if detector is None:
        raise HTTPException(status_code=503, detail="Trained model is unavailable")
    existing = db.query(ScannedMessage).filter(
        ScannedMessage.user_id == user.id,
        ScannedMessage.provider == "android",
        ScannedMessage.external_message_id == payload.external_message_id,
    ).first()
    if existing:
        return {"duplicate": True, "classification": "skipped"}

    result = detector.predict(payload.message, payload.sender)
    row = save_analysis(db, user, "SMS", payload.sender, None, payload.message, result)
    db.add(ScannedMessage(
        user_id=user.id,
        provider="android",
        external_message_id=payload.external_message_id,
        analysis_id=row.id,
    ))
    if result["classification"] in ("spam", "phishing"):
        db.add(Notification(
            user_id=user.id,
            analysis_id=row.id,
            title=f"Possible {result['classification']} detected",
            message=f"An incoming SMS was classified as {result['classification']}.",
        ))
    db.commit()
    return {"duplicate": False, "id": row.id, **result}


@app.post("/api/analyze/email")
def analyze_email(payload: EmailRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if detector is None:
        raise HTTPException(status_code=503, detail="Trained model is unavailable")
    combined = f"{payload.subject}\n{payload.body}"
    sender = f"{payload.sender_name} <{payload.sender}>" if payload.sender_name else payload.sender
    settings = settings_for(user, db)
    result = detector.predict(
        combined,
        payload.sender,
        payload.subject,
        settings.risk_sensitivity,
        settings.classification_threshold,
    )
    row = save_analysis(db, user, "Email", sender, payload.subject, combined, result)
    return {"id": row.id, **result}


@app.get("/api/history")
def history(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Analysis).filter(Analysis.user_id == user.id).order_by(Analysis.created_at.desc()).all()
    return [serialize_analysis(row) for row in rows]


@app.get("/api/history/{analysis_id}")
def history_item(analysis_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Analysis).filter(Analysis.id == analysis_id, Analysis.user_id == user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return serialize_analysis(row)


@app.delete("/api/history/{analysis_id}")
def delete_history_item(analysis_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    row = db.query(Analysis).filter(Analysis.id == analysis_id, Analysis.user_id == user.id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found")
    db.delete(row)
    db.commit()
    return {"deleted": True}


@app.delete("/api/history")
def clear_history(user: User = Depends(current_user), db: Session = Depends(get_db)):
    db.query(Analysis).filter(Analysis.user_id == user.id).delete(synchronize_session=False)
    db.commit()
    return {"deleted": True}


@app.get("/api/dashboard/stats")
def dashboard_stats(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = (
        db.query(Analysis)
        .filter(Analysis.user_id == user.id)
        .order_by(Analysis.created_at.desc())
        .all()
    )
    counts = {name: 0 for name in ("ham", "spam", "phishing")}
    for row in rows:
        counts[row.classification] = counts.get(row.classification, 0) + 1
    return {
        "total": len(rows),
        "ham": counts["ham"],
        "spam": counts["spam"],
        "phishing": counts["phishing"],
        "recent": [serialize_analysis(row) for row in rows[:5]],
    }


@app.get("/api/analytics")
def analytics(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(Analysis).filter(Analysis.user_id == user.id).order_by(Analysis.created_at).all()
    daily: dict[str, dict[str, int]] = {}
    for row in rows:
        day = row.created_at.date().isoformat()
        daily.setdefault(day, {"ham": 0, "spam": 0, "phishing": 0})
        daily[day][row.classification] = daily[day].get(row.classification, 0) + 1
    return {"daily": daily, "total": len(rows)}


@app.get("/api/model/info")
def model_info(user: User = Depends(current_user)):
    return {
        "name": "SMS Spam Baseline",
        "algorithm": "TF-IDF + Multinomial Naive Bayes",
        "dataset": "UCI SMS Spam Collection",
        "dataset_size": 5572,
        "training_date": None,
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "confusion_matrix": None,
        "version": "1.0",
        "status": "available" if detector is not None else "unavailable",
        "phishing_support": "Rule-assisted indicators; no verified three-class model",
    }


@app.get("/api/settings")
def get_settings(user: User = Depends(current_user), db: Session = Depends(get_db)):
    settings = db.query(Setting).filter(Setting.user_id == user.id).first()
    if not settings:
        settings = Setting(user_id=user.id)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return {
        "history_enabled": settings.history_enabled,
        "content_retention_enabled": settings.content_retention_enabled,
        "risk_sensitivity": settings.risk_sensitivity,
        "classification_threshold": settings.classification_threshold,
        "theme": settings.theme,
    }


@app.put("/api/settings")
def update_settings(payload: SettingsRequest, user: User = Depends(current_user), db: Session = Depends(get_db)):
    settings = db.query(Setting).filter(Setting.user_id == user.id).first()
    if not settings:
        settings = Setting(user_id=user.id)
        db.add(settings)
    settings.history_enabled = payload.history_enabled
    settings.content_retention_enabled = payload.content_retention_enabled
    settings.risk_sensitivity = payload.risk_sensitivity
    settings.classification_threshold = payload.classification_threshold
    settings.theme = payload.theme
    db.commit()
    db.refresh(settings)
    return payload
