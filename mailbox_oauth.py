"""Private SQLite state and the policy behind the MCP SDK's OAuth handlers."""

from base64 import urlsafe_b64encode
from collections.abc import Awaitable, Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
from typing import Literal

import httpx
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

CHATGPT_CLIENT = "https://chatgpt.com/oauth/client.json"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
SCOPE = "mailbox:tools"
OWNER = "mailbox-owner"
APPROVAL_TTL = 300
CODE_TTL = 90
ACCESS_TTL = 900
GRANT_TTL = 30 * 24 * 60 * 60
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}")
REFERENCE_PATTERN = re.compile(r"[a-f0-9]{16}")
MetadataLoader = Callable[[], Awaitable[dict]]


@dataclass(frozen=True)
class ApprovalResult:
    status: Literal["unavailable", "pending", "completed", "granted", "denied"]
    state: str | None = None
    code: str | None = None


def digest(value: str) -> str:
    return sha256(value.encode()).hexdigest()


async def load_chatgpt_metadata() -> dict:
    async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
        response = await client.get(CHATGPT_CLIENT)
        response.raise_for_status()
        return response.json()


class MailboxOAuth:
    def __init__(self, database: Path, resource: str, load_metadata: MetadataLoader):
        self.database = database
        self.resource = resource
        self.load_metadata = load_metadata
        self.client: OAuthClientInformationFull | None = None
        self.client_cache_until = 0.0
        fd = os.open(database, os.O_CREAT | os.O_NOFOLLOW | os.O_RDONLY, 0o600)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise PermissionError("OAuth database must be owned by the mailbox owner and have mode 0600")
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS approvals (
                    key TEXT PRIMARY KEY, reference TEXT NOT NULL UNIQUE, params TEXT NOT NULL,
                    expires INTEGER NOT NULL, approved INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS approval_results (
                    key TEXT PRIMARY KEY REFERENCES approvals(key) ON DELETE CASCADE,
                    family TEXT
                );
                CREATE TABLE IF NOT EXISTS credentials (
                    key TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL,
                    resource TEXT NOT NULL, scopes TEXT NOT NULL, expires INTEGER NOT NULL,
                    family TEXT NOT NULL, consumed INTEGER NOT NULL DEFAULT 0, params TEXT
                );
                CREATE INDEX IF NOT EXISTS credential_family ON credentials(family);
            """)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.database)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_id != CHATGPT_CLIENT:
            return None
        if self.client is not None and time.monotonic() < self.client_cache_until:
            return self.client
        try:
            document = await self.load_metadata()
        except (httpx.HTTPError, ValueError):
            return None
        if (
            not isinstance(document, dict)
            or document.get("client_id") != CHATGPT_CLIENT
            or document.get("redirect_uris") != [CHATGPT_REDIRECT]
            or not isinstance(document.get("token_endpoint_auth_methods_supported"), list)
            or "none" not in document["token_endpoint_auth_methods_supported"]
            or not isinstance(document.get("grant_types"), list)
            or not all(grant in document["grant_types"] for grant in ("authorization_code", "refresh_token"))
            or document.get("response_types") != ["code"]
        ):
            return None
        self.client = OAuthClientInformationFull(
            client_id=CHATGPT_CLIENT,
            redirect_uris=[CHATGPT_REDIRECT],
            token_endpoint_auth_method="none",
            scope=SCOPE,
        )
        self.client_cache_until = time.monotonic() + 300
        return self.client

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        raise NotImplementedError("Mailbox clients use the published ChatGPT metadata document")

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource != self.resource:
            raise AuthorizeError("invalid_request", "The mailbox resource is required")
        if not TOKEN_PATTERN.fullmatch(params.code_challenge):
            raise AuthorizeError("invalid_request", "A valid S256 challenge is required")
        key = secrets.token_urlsafe(32)
        reference = secrets.token_hex(8)
        now = int(time.time())
        with self.connect() as db:
            db.execute("DELETE FROM approvals WHERE expires <= ?", (now,))
            if db.execute("SELECT count(*) FROM approvals").fetchone()[0] >= 200:
                raise AuthorizeError("temporarily_unavailable", "Too many pending authorizations")
            db.execute(
                "INSERT INTO approvals (key, reference, params, expires) VALUES (?, ?, ?, ?)",
                (digest(key), reference, params.model_dump_json(), now + APPROVAL_TTL),
            )
        # The web adapter converts the internal key to an HttpOnly cookie before any redirect.
        return f"/oauth/approve/{reference}?key={key}"

    def approval_available(self, reference: str, key: str) -> bool:
        if not REFERENCE_PATTERN.fullmatch(reference) or not TOKEN_PATTERN.fullmatch(key):
            return False
        with self.connect() as db:
            row = db.execute(
                "SELECT 1 FROM approvals WHERE reference = ? AND key = ? AND expires > ?",
                (reference, digest(key), int(time.time())),
            ).fetchone()
        return row is not None

    def approve(self, reference: str) -> bool:
        if not REFERENCE_PATTERN.fullmatch(reference):
            return False
        with self.connect() as db:
            result = db.execute(
                """UPDATE approvals SET approved = 1 WHERE reference = ? AND expires > ? AND approved = 0
                   AND NOT EXISTS (SELECT 1 FROM approval_results WHERE key = approvals.key)""",
                (reference, int(time.time())),
            )
            return result.rowcount == 1

    @staticmethod
    def approval_code(key: str, family: str) -> str:
        # The browser key is not stored. Reconstruct the same code on a retry without storing it in plaintext.
        value = hmac.digest(key.encode(), f"mailbox authorization code v1:{family}".encode(), "sha256")
        return urlsafe_b64encode(value).decode().rstrip("=")

    def finish(self, reference: str, key: str, approve: bool) -> ApprovalResult:
        if not REFERENCE_PATTERN.fullmatch(reference) or not TOKEN_PATTERN.fullmatch(key):
            return ApprovalResult("unavailable")
        key_digest = digest(key)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            row = db.execute(
                """SELECT approvals.params, approvals.approved, approval_results.family,
                          approval_results.key IS NOT NULL AS finished
                   FROM approvals LEFT JOIN approval_results USING (key)
                   WHERE reference = ? AND approvals.key = ? AND expires > ?""",
                (reference, key_digest, now),
            ).fetchone()
            if row is None:
                return ApprovalResult("unavailable")
            params = AuthorizationParams.model_validate_json(row["params"])
            if params.resource != self.resource:
                return ApprovalResult("unavailable")
            if row["finished"]:
                if row["family"] is None and not approve:
                    return ApprovalResult("denied", params.state)
                if row["family"] is not None and approve:
                    code = self.approval_code(key, row["family"])
                    live_code = db.execute(
                        "SELECT 1 FROM credentials WHERE key = ? AND kind = 'code' AND expires > ?",
                        (digest(code), now),
                    ).fetchone()
                    if live_code is not None:
                        return ApprovalResult("granted", params.state, code)
                return ApprovalResult("completed")
            if approve and not row["approved"]:
                return ApprovalResult("pending")

            family = None
            if approve:
                family = secrets.token_hex(16)
                code = self.approval_code(key, family)
                db.execute("DELETE FROM credentials WHERE expires <= ?", (now,))
                self.save(db, code, "code", params.scopes or [SCOPE], now + CODE_TTL, family, row["params"])
            db.execute("INSERT INTO approval_results (key, family) VALUES (?, ?)", (key_digest, family))
            db.execute("UPDATE approvals SET expires = ? WHERE key = ?", (now + CODE_TTL, key_digest))
            if approve:
                return ApprovalResult("granted", params.state, code)
            return ApprovalResult("denied", params.state)

    def save(self, db: sqlite3.Connection, value: str, kind: str, scopes: list[str],
             expires: int, family: str, params: str | None = None) -> None:
        db.execute(
            """INSERT INTO credentials (key, kind, client_id, resource, scopes, expires, family, params)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (digest(value), kind, CHATGPT_CLIENT, self.resource, " ".join(scopes), expires, family, params),
        )

    def lookup(self, value: str, kind: str) -> sqlite3.Row | None:
        if not TOKEN_PATTERN.fullmatch(value):
            return None
        with self.connect() as db:
            return db.execute(
                """SELECT * FROM credentials WHERE key = ? AND kind = ?
                   AND expires > ? AND resource = ? AND client_id = ?""",
                (digest(value), kind, int(time.time()), self.resource, CHATGPT_CLIENT),
            ).fetchone()

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> AuthorizationCode | None:
        row = self.lookup(authorization_code, "code")
        if row is None:
            return None
        params = AuthorizationParams.model_validate_json(row["params"])
        return AuthorizationCode(
            code=authorization_code, scopes=row["scopes"].split(), expires_at=row["expires"],
            client_id=row["client_id"], code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=True,
            resource=row["resource"], subject=OWNER,
        )

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode) -> OAuthToken:
        now = int(time.time())
        with self.connect() as db:
            row = db.execute(
                """DELETE FROM credentials WHERE key = ? AND kind = 'code' AND expires > ?
                   AND client_id = ? AND resource = ? RETURNING family""",
                (digest(authorization_code.code), now, client.client_id, self.resource),
            ).fetchone()
            if row is None:
                raise TokenError("invalid_grant", "Authorization code expired or was already used")
            return self.issue(db, authorization_code.scopes, row["family"], now, now + GRANT_TTL)

    def issue(self, db: sqlite3.Connection, scopes: list[str], family: str, now: int, deadline: int) -> OAuthToken:
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        lifetime = min(ACCESS_TTL, deadline - now)
        self.save(db, access, "access", scopes, now + lifetime, family)
        self.save(db, refresh, "refresh", scopes, deadline, family)
        return OAuthToken(access_token=access, refresh_token=refresh, expires_in=lifetime, scope=" ".join(scopes))

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        row = self.lookup(refresh_token, "refresh")
        if row is None:
            return None
        return RefreshToken(token=refresh_token, client_id=row["client_id"], scopes=row["scopes"].split(),
                            expires_at=row["expires"], resource=row["resource"], subject=OWNER)

    async def exchange_refresh_token(self, client: OAuthClientInformationFull,
                                     refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        now = int(time.time())
        with self.connect() as db:
            # Acquire the write lock before reading the current state so simultaneous exchanges cannot both succeed.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """SELECT family, expires, consumed FROM credentials WHERE key = ? AND kind = 'refresh'
                   AND expires > ? AND client_id = ? AND resource = ?""",
                (digest(refresh_token.token), now, client.client_id, self.resource),
            ).fetchone()
            if row is not None and row["consumed"]:
                db.execute("DELETE FROM credentials WHERE family = ?", (row["family"],))
            elif row is not None:
                db.execute("UPDATE credentials SET consumed = 1 WHERE key = ?", (digest(refresh_token.token),))
                db.execute("DELETE FROM credentials WHERE family = ? AND kind = 'access'", (row["family"],))
                return self.issue(db, scopes, row["family"], now, row["expires"])
        raise TokenError("invalid_grant", "Refresh token expired or was already used")

    async def verify_token(self, token: str) -> AccessToken | None:
        row = self.lookup(token, "access")
        if row is None:
            return None
        return AccessToken(token=token, client_id=row["client_id"], scopes=row["scopes"].split(),
                           expires_at=row["expires"], resource=row["resource"], subject=OWNER)

    async def load_access_token(self, token: str) -> AccessToken | None:
        return await self.verify_token(token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with self.connect() as db:
            db.execute(
                """DELETE FROM credentials WHERE family = (
                    SELECT family FROM credentials WHERE key = ? AND client_id = ? AND resource = ?
                )""",
                (digest(token.token), token.client_id, self.resource),
            )
