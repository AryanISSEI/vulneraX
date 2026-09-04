import os
import re
import secrets
import logging
from datetime import datetime, timedelta
import bcrypt
import jwt
from fastapi import HTTPException, Security
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

logger = logging.getLogger(__name__)


def _load_or_generate_secret() -> str:
    """
    Load JWT secret from environment, or generate and persist a random one.

    Priority:
    1. JWT_SECRET environment variable (recommended for production)
    2. Persisted secret in app data directory (auto-generated on first run)
    """
    env_secret = os.getenv("JWT_SECRET")
    if env_secret:
        return env_secret

    # Determine app data directory (same logic as database.py)
    import platform
    if platform.system() == "Windows":
        base = os.getenv("APPDATA") or os.path.expanduser("~")
        app_data_dir = os.path.join(base, "VulneraX")
    else:
        app_data_dir = os.path.join(os.path.expanduser("~"), ".vulnerax")

    os.makedirs(app_data_dir, exist_ok=True)
    secret_file = os.path.join(app_data_dir, "jwt_secret")

    if os.path.isfile(secret_file):
        try:
            with open(secret_file, "r") as f:
                stored = f.read().strip()
            if len(stored) >= 32:
                return stored
        except OSError:
            pass

    # Generate a new cryptographically secure secret
    new_secret = secrets.token_hex(32)
    try:
        with open(secret_file, "w") as f:
            f.write(new_secret)
        logger.warning(
            "JWT_SECRET not set. Generated and saved a random secret to %s. "
            "Set the JWT_SECRET environment variable for production deployments.",
            secret_file,
        )
    except OSError as e:
        logger.warning(
            "JWT_SECRET not set and could not persist generated secret: %s. "
            "A new secret will be generated on each restart, invalidating existing tokens.",
            e,
        )
    return new_secret


SECRET_KEY = _load_or_generate_secret()
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 24 hours
ACCESS_TOKEN_REMEMBER_EXPIRE_MINUTES = 60 * 24 * 30  # 30 days

security = HTTPBearer()


def verify_password(plain_password, hashed_password):
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except ValueError:
        return False

def get_password_hash(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def validate_password_strength(password: str) -> list[str]:
    """
    Validate password meets strength requirements.
    Returns a list of error messages. Empty list means the password is valid.
    """
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if not re.search(r'[A-Z]', password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r'[a-z]', password):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r'[0-9]', password):
        errors.append("Password must contain at least one digit.")
    if not re.search(r'[!@#$%^&*()_+\-=\[\]{};\':"\\|,.<>\/?~`]', password):
        errors.append("Password must contain at least one special character.")
    return errors


def create_access_token(data: dict, remember_me: bool = False):
    to_encode = data.copy()
    expire_minutes = ACCESS_TOKEN_REMEMBER_EXPIRE_MINUTES if remember_me else ACCESS_TOKEN_EXPIRE_MINUTES
    expire = datetime.utcnow() + timedelta(minutes=expire_minutes)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(credentials: HTTPAuthorizationCredentials = Security(security)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return int(user_id)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")
