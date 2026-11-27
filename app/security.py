
import os
import secrets
from pathlib import Path

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_FILE = BASE_DIR / ".clientflow_secret"

# Use a deployment environment variable when provided.
# Otherwise, create a persistent local development secret.
SECRET_KEY = os.getenv("CLIENTFLOW_SECRET_KEY")

if not SECRET_KEY:
    if SECRET_FILE.exists():
        SECRET_KEY = SECRET_FILE.read_text(encoding="utf-8").strip()
    else:
        SECRET_KEY = secrets.token_urlsafe(48)
        SECRET_FILE.write_text(SECRET_KEY, encoding="utf-8")

serializer = URLSafeTimedSerializer(SECRET_KEY)


def get_user_id_from_token(token: str):
    try:
        payload = serializer.loads(token, max_age=60 * 60 * 24)
        user_id = payload.get("user_id")
        return int(user_id) if user_id is not None else None
    except (BadSignature, SignatureExpired, TypeError, ValueError):
        return None
