import os
from datetime import datetime, timedelta, timezone

from cryptography.fernet import Fernet
import jwt
from jwt import InvalidTokenError
from passlib.context import CryptContext
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SPAM_GUARD_SECRET", "")
TOKEN_KEY = os.getenv("SPAM_GUARD_TOKEN_KEY", "")
ALGORITHM = "HS256"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

if len(SECRET_KEY) < 32:
    raise RuntimeError("SPAM_GUARD_SECRET must be set to a cryptographically random value of at least 32 characters")

if not TOKEN_KEY:
    raise RuntimeError("SPAM_GUARD_TOKEN_KEY must be set to a Fernet-compatible random value")


def _token_cipher() -> Fernet:
    try:
        return Fernet(TOKEN_KEY.encode())
    except (TypeError, ValueError) as exc:
        raise RuntimeError("SPAM_GUARD_TOKEN_KEY must be a valid Fernet key") from exc


def encrypt_secret(value: str) -> str:
    return _token_cipher().encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    return _token_cipher().decrypt(value.encode()).decode()


def create_oauth_state(user_id: int, provider: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=10)
    return jwt.encode(
        {"sub": str(user_id), "provider": provider, "purpose": "email-oauth", "exp": expire},
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


def decode_oauth_state(state: str, provider: str) -> int:
    try:
        payload = jwt.decode(state, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("purpose") != "email-oauth" or payload.get("provider") != provider:
            raise ValueError("Invalid OAuth state")
        return int(payload["sub"])
    except (InvalidTokenError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid OAuth state") from exc


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_token(user_id: int) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=12)
    return jwt.encode({"sub": str(user_id), "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> int:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return int(payload["sub"])
    except (InvalidTokenError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("Invalid token") from exc
