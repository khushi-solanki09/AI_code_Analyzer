"""Passwords and JWT tokens.

* Passwords are hashed with scrypt (werkzeug); the plain password is never stored or logged.
* Tokens are HS256 JWTs with a short life. Decoding pins the algorithm, so a token that claims
  `alg: none` or another algorithm is rejected.
* The signing key comes from JWT_SECRET. Without it a random key is made for this process only
  (fine for local runs; every restart logs everyone out), and a warning is logged.
"""

import datetime
import logging
import os
import re
import secrets

import jwt
from werkzeug.security import check_password_hash, generate_password_hash

log = logging.getLogger("analyzer")

ALGORITHM = "HS256"
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
MIN_PASSWORD, MAX_PASSWORD = 8, 128
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def get_secret():
    secret = os.environ.get("JWT_SECRET")
    if secret:
        return secret
    log.warning("JWT_SECRET is not set: using a random key for this process only. Set JWT_SECRET in production.")
    return secrets.token_urlsafe(48)


def clean_email(value):
    if not isinstance(value, str):
        return None
    email = value.strip().lower()
    return email if len(email) <= 254 and EMAIL_RE.match(email) else None


def password_problem(value):
    if not isinstance(value, str):
        return "Password must be a string."
    if len(value) < MIN_PASSWORD:
        return "Password must be at least %d characters." % MIN_PASSWORD
    if len(value) > MAX_PASSWORD:
        return "Password must be at most %d characters." % MAX_PASSWORD
    return None


def hash_password(password):
    return generate_password_hash(password)


def verify_password(password, stored_hash):
    """Always does the same amount of hashing work, even for an unknown user (stored_hash=None)."""
    ok = check_password_hash(stored_hash or _DUMMY_HASH, password)
    return ok and stored_hash is not None


def make_token(user_id, secret, minutes=60):
    now = datetime.datetime.now(datetime.timezone.utc)
    claims = {"sub": str(user_id), "iat": now, "exp": now + datetime.timedelta(minutes=minutes)}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


def read_token(token, secret):
    """The user id inside a valid, unexpired token, or None."""
    try:
        claims = jwt.decode(token, secret, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
        return int(claims["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        return None


def bearer_token(header):
    if not header or not header.startswith("Bearer "):
        return None
    token = header[7:].strip()
    return token or None
