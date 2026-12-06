"""PostgreSQL-backed persistence for :class:`origo.OAuthProvider`.

The same interface and the same guarantees as :class:`SQLiteOAuthStorage`,
in a PostgreSQL database the host service already has, instead of a file on
a volume. Select it with ``OAuthProvider(storage_url="postgresql://...")``
or the ``ORIGO_STORAGE_URL`` environment variable. Needs the ``postgres``
extra (``pip install "origo[postgres]"``, psycopg 3).

What is stored, and how, is exactly as in ``sqlite_storage``: codes, access
and refresh tokens, and dynamic clients' secrets as SHA-256 hashes only;
pre-seeded clients never; sign-in claims in plaintext JSON (personal data);
IdP refresh tokens sealed.

Isolation. Every table lives in one schema of its own, ``origo_<16 hex>``
by default: derived from ``base_url`` and ``mcp_path`` exactly as the
SQLite file name is, so two origo deployments sharing one database never
see each other's clients or tokens (a token one issued must not verify at
the other). ``storage_schema`` / ``ORIGO_STORAGE_SCHEMA`` names it instead.
The schema also keeps origo's tables out of the host's own migrations: an
Alembic autogenerate over the default schema never sees them.

Schema changes. On open, origo creates its schema, tables and indexes with
``IF NOT EXISTS`` (expand-only, idempotent) under an advisory lock, as the
SQLite backend does for its file. It never drops or alters anything, so an
older image of the host keeps working on what a newer one created. The
database role needs ``CREATE`` on the database (a database's owner has it).

Concurrency. One connection guarded by a lock serves all threads of a
process. Every single-use exchange (codes, refresh tokens, pending sign-ins,
assertion ids) is one ``DELETE ... RETURNING`` or runs in a transaction that
first takes a transaction-scoped advisory lock on this schema, the
equivalent of SQLite's ``BEGIN IMMEDIATE``: two processes (two replicas)
never both redeem one credential, and a family revocation never interleaves
with a token minted in that family. A broken connection is replaced on the
next call; the call that hit it fails. Calls block the calling thread for a
network round trip (typically about a millisecond on a cluster network), as
SQLite calls block for a disk write.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import warnings
from contextlib import contextmanager
from typing import Iterator, Optional

from . import storage as _mem
from .sqlite_storage import _dump_claims, _hash, _load_claims

try:  # optional dependency: the postgres extra
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - exercised only without the extra
    psycopg = None  # type: ignore[assignment]
    dict_row = None  # type: ignore[assignment]
    conninfo_to_dict = None  # type: ignore[assignment]


_SCHEMA_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
# Never origo's: a host's tables (public) or the catalog. CREATE TABLE IF NOT
# EXISTS would silently adopt a host table of the same name.
_RESERVED_SCHEMA = re.compile(r"^(public|information_schema|pg_.*)$")

# Session settings on every connection, in milliseconds. A replica that
# stalls holding the schema lock must not stall every other replica: a lock
# wait gives up after 5 s (SQLite's busy_timeout), a statement after 15 s,
# and a transaction left idle (a frozen client) is ended after 30 s. TCP
# keepalives let the server notice a vanished client in about a minute
# instead of the kernel's two hours.
_SESSION_OPTIONS = "-c lock_timeout=5000 -c statement_timeout=15000 -c idle_in_transaction_session_timeout=30000"
_KEEPALIVES = {"keepalives": 1, "keepalives_idle": 30, "keepalives_interval": 10, "keepalives_count": 3}

# DDL with "{s}" for the (validated, quoted) schema. CREATE ... IF NOT EXISTS
# only: re-running it is a no-op, and nothing here drops or alters.
_DDL = (
    "CREATE SCHEMA IF NOT EXISTS {s}",
    """CREATE TABLE IF NOT EXISTS {s}.clients (
        client_id TEXT PRIMARY KEY,
        secret_hash TEXT,
        redirect_uris TEXT NOT NULL,
        token_endpoint_auth_method TEXT NOT NULL,
        client_metadata TEXT NOT NULL,
        registered_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.codes (
        code_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        code_challenge_method TEXT NOT NULL,
        resource TEXT,
        scope TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        claims TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.tokens (
        token_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        resource TEXT,
        scope TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        family TEXT,
        claims TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        client_id TEXT NOT NULL,
        resource TEXT,
        scope TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL,
        family TEXT NOT NULL,
        claims TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.consumed_refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        family TEXT NOT NULL,
        retain_until DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.revoked_families (
        family TEXT PRIMARY KEY,
        retain_until DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.pending_logins (
        state_hash TEXT PRIMARY KEY,
        data TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS {s}.idp_tokens (
        key TEXT PRIMARY KEY,
        sealed TEXT NOT NULL,
        expires_at DOUBLE PRECISION NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS idx_tokens_family ON {s}.tokens (family)",
    "CREATE INDEX IF NOT EXISTS idx_pending_logins_expires ON {s}.pending_logins (expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON {s}.refresh_tokens (family)",
)

_SCHEMA_DDL_KEY = "{s}"


def _ddl_object(stmt: str) -> str:
    """The name a _DDL statement creates: a table or index name, or
    _SCHEMA_DDL_KEY for the schema itself."""
    name = re.search(r"IF NOT EXISTS (\S+)", stmt).group(1)
    return name.split(".", 1)[1] if name.startswith("{s}.") else name


# Housekeeping runs at most this often per process: a DELETE sweep over eight
# tables on every write would cost a round trip each, which SQLite's local
# file never charged. Expiry is still exact: every read checks expires_at.
_CLEANUP_INTERVAL = 60.0


def normalize_dsn(url: str) -> str:
    """Accept the URL forms host services already have: a SQLAlchemy driver
    suffix (postgresql+asyncpg://, postgresql+psycopg://) is dropped, and
    postgres:// is read as postgresql://."""
    url = url.strip()
    url = re.sub(r"^postgres(ql)?\+[a-z0-9_]+://", "postgresql://", url)
    url = re.sub(r"^postgres://", "postgresql://", url)
    if not url.startswith("postgresql://"):
        raise ValueError("origo: storage_url must be a postgresql:// URL")
    return url


def is_postgres_url(url: Optional[str]) -> bool:
    return bool(url) and re.match(r"^postgres(ql)?(\+[a-z0-9_]+)?://", url.strip()) is not None


class PostgresOAuthStorage:
    """PostgreSQL-backed OAuthStorage with the same interface as the in-memory one."""

    def __init__(
        self,
        url: str,
        schema: str,
        token_ttl: int = 3600,
        refresh_token_ttl: int = 30 * 24 * 3600,
        client_ttl: Optional[int] = None,
        max_dynamic_clients: int = 1000,
        max_pending_logins: int = 10000,
        connect_timeout: int = 10,
    ):
        if psycopg is None:
            raise ImportError('origo: PostgreSQL storage needs psycopg 3: pip install "origo[postgres]"')
        if not _SCHEMA_NAME.match(schema or "") or _RESERVED_SCHEMA.match(schema):
            raise ValueError(
                "origo: storage_schema must be lowercase letters, digits and underscores, "
                "starting with a letter or underscore, at most 63 characters, and not "
                f"public, information_schema or pg_*; got {schema!r}"
            )
        self.token_ttl = token_ttl
        self.refresh_token_ttl = refresh_token_ttl
        self.client_ttl = client_ttl
        self.max_dynamic_clients = max_dynamic_clients
        self.max_pending_logins = max_pending_logins
        self.schema = schema
        self._dsn = normalize_dsn(url)
        # Keep any options the URL already carries (a search_path, say):
        # ours are added after them, not in their place.
        url_options = conninfo_to_dict(self._dsn).get("options")
        self._options = f"{url_options} {_SESSION_OPTIONS}" if url_options else _SESSION_OPTIONS
        self._connect_timeout = connect_timeout
        self._s = f'"{schema}"'
        self._seeded: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._last_cleanup = 0.0
        self._conn = None
        self._closed = False
        with self._lock:
            with self._tx() as cur:
                # Run only what is missing. CREATE ... IF NOT EXISTS checks
                # privileges before existence (CREATE on the database for the
                # schema, ownership of the table for an index), so a role
                # with rights on an existing schema only must not run it.
                cur.execute(
                    "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = %s",
                    (schema,),
                )
                existing = {r["relname"] for r in cur.fetchall()}
                cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (schema,))
                if cur.fetchone():
                    existing.add(_SCHEMA_DDL_KEY)
                for stmt in _DDL:
                    if _ddl_object(stmt) not in existing:
                        cur.execute(stmt.format(s=self._s))

    # --- Connection and transactions ---

    def _connection(self):
        if self._closed:
            raise RuntimeError("origo: PostgresOAuthStorage is closed")
        conn = self._conn
        if conn is None or conn.closed or conn.broken:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # pragma: no cover - best effort on a dead socket
                    pass
            self._conn = conn = psycopg.connect(
                self._dsn,
                autocommit=True,
                row_factory=dict_row,
                connect_timeout=self._connect_timeout,
                application_name="origo",
                options=self._options,
                # No server-side prepared statements: they break behind a
                # transaction-pooling proxy (PgBouncer and the like).
                prepare_threshold=None,
                **_KEEPALIVES,
            )
        return conn

    @contextmanager
    def _tx(self) -> Iterator["psycopg.Cursor"]:
        """One transaction holding this schema's advisory lock: the
        equivalent of SQLite's BEGIN IMMEDIATE across every process that
        shares the schema. Caller holds self._lock."""
        conn = self._connection()
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"origo:{self.schema}",))
                yield cur

    def _one(self, sql: str, params: tuple = ()) -> Optional[dict]:
        with self._connection().cursor() as cur:
            cur.execute(sql.format(s=self._s), params)
            return cur.fetchone()

    def _exec(self, sql: str, params: tuple = ()) -> None:
        with self._connection().cursor() as cur:
            cur.execute(sql.format(s=self._s), params)

    # --- Clients ---

    def seed_clients(self, clients: dict[str, str], redirect_uris: Optional[dict[str, list]] = None) -> None:
        """Seed pre-registered clients (kept in memory only, never persisted).
        Same fail-closed semantics as OAuthStorage.seed_clients."""
        redirect_uris = redirect_uris or {}
        if clients and not any(redirect_uris.values()):
            warnings.warn(
                "OAuthProvider: clients seeded with no redirect_uris — "
                "they will reject every redirect_uri at /authorize (fail closed). "
                "Specify allowed URIs in production.",
                UserWarning,
                stacklevel=3,
            )
        for client_id, secret in clients.items():
            allowed_redirect_uris, allow_any = _mem._resolve_seed_redirect_uris(
                client_id, secret, redirect_uris.get(client_id)
            )
            self._seeded[client_id] = {
                "secret": secret,
                "redirect_uris": allowed_redirect_uris,
                "allow_any_redirect_uri": allow_any,
                "token_endpoint_auth_method": "client_secret_post",
                "client_metadata": {},
                "registered_at": None,
            }
            # A seeded id shadows (and replaces) any persisted dynamic client.
            with self._lock:
                self._exec("DELETE FROM {s}.clients WHERE client_id = %s", (client_id,))
            if not allowed_redirect_uris and not allow_any:
                warnings.warn(
                    f"OAuthProvider: client '{client_id}' seeded with no redirect_uris — "
                    "it will reject every redirect_uri at /authorize (fail closed). "
                    "Specify allowed URIs to make it usable.",
                    UserWarning,
                    stacklevel=2,
                )

    def register_client(
        self,
        client_id: str,
        client_secret: Optional[str],
        redirect_uris: list[str] = (),
        token_endpoint_auth_method: str = "client_secret_post",
        client_metadata: Optional[dict] = None,
    ) -> None:
        """Dynamically register a new client (public mode, DCR or CIMD).
        The secret is stored as a SHA-256 hash."""
        if "\x00" in client_id:
            raise ValueError("client_id must not contain NUL")
        with self._lock:
            self._cleanup_expired()
            with self._tx() as cur:
                # Expired clients never hold a slot, whatever the sweep's pace.
                if self.client_ttl is not None:
                    cur.execute(
                        f"DELETE FROM {self._s}.clients WHERE registered_at + %s <= %s",
                        (self.client_ttl, _mem._now()),
                    )
                cur.execute(f"SELECT 1 FROM {self._s}.clients WHERE client_id = %s", (client_id,))
                if cur.fetchone() is None:
                    cur.execute(f"SELECT COUNT(*) AS n FROM {self._s}.clients")
                    if cur.fetchone()["n"] >= self.max_dynamic_clients:
                        raise ValueError("Maximum number of dynamic clients reached")
                cur.execute(
                    f"INSERT INTO {self._s}.clients "
                    "(client_id, secret_hash, redirect_uris, token_endpoint_auth_method, client_metadata, registered_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, "
                    "redirect_uris = EXCLUDED.redirect_uris, "
                    "token_endpoint_auth_method = EXCLUDED.token_endpoint_auth_method, "
                    "client_metadata = EXCLUDED.client_metadata, registered_at = EXCLUDED.registered_at",
                    (
                        client_id,
                        _hash(client_secret) if client_secret is not None else None,
                        json.dumps(list(redirect_uris)),
                        token_endpoint_auth_method,
                        json.dumps(client_metadata or {}),
                        _mem._now(),
                    ),
                )

    def _get_dynamic_client(self, client_id: str) -> Optional[dict]:
        # PostgreSQL text can't hold NUL (SQLite's can): such an id can't
        # name a stored client, and must not reach the driver as an error.
        if not isinstance(client_id, str) or "\x00" in client_id:
            return None
        with self._lock:
            row = self._one("SELECT * FROM {s}.clients WHERE client_id = %s", (client_id,))
            if row is None:
                return None
            if self.client_ttl is not None and _mem._now() - row["registered_at"] > self.client_ttl:
                self._exec("DELETE FROM {s}.clients WHERE client_id = %s", (client_id,))
                return None
            return row

    def get_client_secret(self, client_id: str) -> Optional[str]:
        """Plaintext secret for seeded clients only (dynamic ones are hashed)."""
        seeded = self._seeded.get(client_id)
        if seeded is not None:
            return seeded["secret"]
        return None

    def verify_client_secret(self, client_id: str, client_secret: str) -> bool:
        seeded = self._seeded.get(client_id)
        if seeded is not None:
            if seeded["secret"] is None:
                return False
            return _mem._secret_matches(seeded["secret"], client_secret)
        row = self._get_dynamic_client(client_id)
        if row is None or row["secret_hash"] is None:
            return False
        if not isinstance(client_secret, str):
            return False
        return _mem._secret_matches(row["secret_hash"], _hash(client_secret))

    def get_client_auth_method(self, client_id: str) -> Optional[str]:
        seeded = self._seeded.get(client_id)
        if seeded is not None:
            return seeded["token_endpoint_auth_method"]
        row = self._get_dynamic_client(client_id)
        return row["token_endpoint_auth_method"] if row else None

    def get_client_metadata(self, client_id: str) -> Optional[dict]:
        seeded = self._seeded.get(client_id)
        if seeded is not None:
            return seeded["client_metadata"]
        row = self._get_dynamic_client(client_id)
        return json.loads(row["client_metadata"]) if row else None

    def client_exists(self, client_id: str) -> bool:
        return client_id in self._seeded or self._get_dynamic_client(client_id) is not None

    def is_redirect_uri_allowed(self, client_id: str, redirect_uri: str) -> bool:
        seeded = self._seeded.get(client_id)
        if seeded is not None:
            allowed = seeded["redirect_uris"]
            return bool(allowed and redirect_uri in allowed)
        row = self._get_dynamic_client(client_id)
        if row is None:
            return False
        allowed = json.loads(row["redirect_uris"])
        return bool(allowed and redirect_uri in allowed)

    def allows_any_redirect_uri(self, client_id: str) -> bool:
        """Seeded clients only, as SQLiteOAuthStorage: a persisted row never
        gains wildcard behaviour."""
        seeded = self._seeded.get(client_id)
        return bool(seeded is not None and seeded.get("allow_any_redirect_uri") and seeded.get("secret"))

    # --- Expiry ---

    def _cleanup_expired(self) -> None:
        now = _mem._now()
        with self._lock:
            if now - self._last_cleanup < _CLEANUP_INTERVAL:
                return
            with self._connection().cursor() as cur:
                for table, column in (
                    ("codes", "expires_at"),
                    ("tokens", "expires_at"),
                    ("refresh_tokens", "expires_at"),
                    ("consumed_refresh_tokens", "retain_until"),
                    ("revoked_families", "retain_until"),
                    ("pending_logins", "expires_at"),
                    ("idp_tokens", "expires_at"),
                ):
                    cur.execute(f"DELETE FROM {self._s}.{table} WHERE {column} <= %s", (now,))
                if self.client_ttl is not None:
                    cur.execute(
                        f"DELETE FROM {self._s}.clients WHERE registered_at + %s <= %s", (self.client_ttl, now)
                    )
            # Only after a sweep that ran: a failed one is retried next call.
            self._last_cleanup = now

    # --- Auth codes ---

    def store_code(
        self,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        resource: Optional[str] = None,
        scope: str = "",
        claims: Optional[dict] = None,
    ) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._cleanup_expired()
            self._exec(
                "INSERT INTO {s}.codes (code_hash, client_id, redirect_uri, code_challenge, "
                "code_challenge_method, resource, scope, expires_at, claims) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    _hash(code),
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    resource,
                    scope,
                    _mem._now() + 60,  # codes expire in 60 seconds
                    _dump_claims(claims),
                ),
            )
        return code

    def exchange_code(self, code: str) -> Optional[dict]:
        """Return and consume a code. None if missing or expired. One
        DELETE ... RETURNING: of two concurrent redemptions, one gets None."""
        if not isinstance(code, str):
            return None
        with self._lock:
            row = self._one("DELETE FROM {s}.codes WHERE code_hash = %s RETURNING *", (_hash(code),))
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return {
            "client_id": row["client_id"],
            "redirect_uri": row["redirect_uri"],
            "code_challenge": row["code_challenge"],
            "code_challenge_method": row["code_challenge_method"],
            "resource": row["resource"],
            "scope": row["scope"],
            "claims": _load_claims(row["claims"]),
            "expires_at": row["expires_at"],
        }

    # --- Tokens ---

    def store_token(
        self,
        client_id: str,
        resource: Optional[str] = None,
        scope: str = "",
        family: Optional[str] = None,
        claims: Optional[dict] = None,
    ) -> str:
        token = secrets.token_urlsafe(48)
        with self._lock:
            self._cleanup_expired()
            # Check-and-insert under the schema lock: a concurrent family
            # revocation lands entirely before (we refuse) or after (its
            # DELETE sweeps this row), never between.
            with self._tx() as cur:
                if family is not None and self._family_revoked(cur, family):
                    raise _mem.FamilyRevokedError(family)
                cur.execute(
                    f"INSERT INTO {self._s}.tokens (token_hash, client_id, resource, scope, expires_at, family, claims) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (_hash(token), client_id, resource, scope, _mem._now() + self.token_ttl, family, _dump_claims(claims)),
                )
        return token

    def verify_token(self, token: str) -> Optional[dict]:
        """Return token metadata if valid, None otherwise."""
        if not isinstance(token, str):
            return None
        token_hash = _hash(token)
        with self._lock:
            row = self._one("SELECT * FROM {s}.tokens WHERE token_hash = %s", (token_hash,))
            if row is None:
                return None
            if _mem._now() > row["expires_at"]:
                self._exec("DELETE FROM {s}.tokens WHERE token_hash = %s", (token_hash,))
                return None
        return {
            "client_id": row["client_id"],
            "resource": row["resource"],
            "scope": row["scope"],
            "expires_at": row["expires_at"],
            "family": row["family"],
            "claims": _load_claims(row["claims"]),
        }

    # --- Refresh tokens ---

    def store_refresh_token(
        self,
        client_id: str,
        resource: Optional[str] = None,
        scope: str = "",
        family: Optional[str] = None,
        claims: Optional[dict] = None,
    ) -> str:
        """Store a refresh token. `family` groups a token with every token
        rotated from the same original grant; one is generated when omitted."""
        token = secrets.token_urlsafe(48)
        with self._lock:
            self._cleanup_expired()
            with self._tx() as cur:
                if family is not None and self._family_revoked(cur, family):
                    raise _mem.FamilyRevokedError(family)
                cur.execute(
                    f"INSERT INTO {self._s}.refresh_tokens "
                    "(token_hash, client_id, resource, scope, expires_at, family, claims) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (
                        _hash(token),
                        client_id,
                        resource,
                        scope,
                        _mem._now() + self.refresh_token_ttl,
                        family or secrets.token_urlsafe(16),
                        _dump_claims(claims),
                    ),
                )
        return token

    def peek_refresh_token(self, refresh_token: str) -> Optional[dict]:
        """A live refresh token's metadata, without consuming it."""
        if not isinstance(refresh_token, str):
            return None
        with self._lock:
            row = self._one("SELECT * FROM {s}.refresh_tokens WHERE token_hash = %s", (_hash(refresh_token),))
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return {
            "client_id": row["client_id"],
            "resource": row["resource"],
            "scope": row["scope"],
            "expires_at": row["expires_at"],
            "family": row["family"],
            "claims": _load_claims(row["claims"]),
        }

    def exchange_refresh_token(self, refresh_token: str) -> Optional[dict]:
        """Return and consume a refresh token (rotation). None if missing or
        expired. Replaying an already-consumed refresh token revokes its
        entire family (see OAuthStorage.exchange_refresh_token)."""
        if not isinstance(refresh_token, str):
            return None
        token_hash = _hash(refresh_token)
        with self._lock:
            with self._tx() as cur:
                cur.execute(
                    f"SELECT family FROM {self._s}.consumed_refresh_tokens WHERE token_hash = %s", (token_hash,)
                )
                consumed = cur.fetchone()
                if consumed is not None:
                    self._revoke_family(cur, consumed["family"])
                    return None
                cur.execute(f"DELETE FROM {self._s}.refresh_tokens WHERE token_hash = %s RETURNING *", (token_hash,))
                row = cur.fetchone()
                if row is not None and _mem._now() <= row["expires_at"]:
                    cur.execute(
                        f"INSERT INTO {self._s}.consumed_refresh_tokens (token_hash, family, retain_until) "
                        "VALUES (%s, %s, %s) ON CONFLICT (token_hash) DO UPDATE SET "
                        "family = EXCLUDED.family, retain_until = EXCLUDED.retain_until",
                        (token_hash, row["family"], _mem._now() + self.refresh_token_ttl),
                    )
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return {
            "client_id": row["client_id"],
            "resource": row["resource"],
            "scope": row["scope"],
            "expires_at": row["expires_at"],
            "family": row["family"],
            "claims": _load_claims(row["claims"]),
        }

    def _family_revoked(self, cur, family: str) -> bool:
        cur.execute(
            f"SELECT 1 FROM {self._s}.revoked_families WHERE family = %s AND retain_until > %s",
            (family, _mem._now()),
        )
        return cur.fetchone() is not None

    def _revoke_family(self, cur, family: Optional[str]) -> None:
        if not family:
            return
        cur.execute(f"DELETE FROM {self._s}.refresh_tokens WHERE family = %s", (family,))
        cur.execute(f"DELETE FROM {self._s}.tokens WHERE family = %s", (family,))
        cur.execute(f"DELETE FROM {self._s}.idp_tokens WHERE key = %s", (f"family:{family}",))
        # Persistent marker: an in-flight refresh that already exchanged this
        # family's token must not be able to mint replacements afterwards.
        cur.execute(
            f"INSERT INTO {self._s}.revoked_families (family, retain_until) VALUES (%s, %s) "
            "ON CONFLICT (family) DO UPDATE SET retain_until = EXCLUDED.retain_until",
            (family, _mem._now() + self.refresh_token_ttl),
        )

    def revoke_family(self, family: Optional[str]) -> None:
        """Revoke every live refresh and access token belonging to a family."""
        with self._lock:
            with self._tx() as cur:
                self._revoke_family(cur, family)

    # --- Sealed IdP refresh tokens and single-use keys ---

    def claim_once(self, key: str, ttl: float) -> bool:
        """Mark key used for ttl seconds. True the first time; False while an
        earlier claim of the same key is live (a replayed assertion jti)."""
        with self._lock:
            with self._tx() as cur:
                now = _mem._now()
                cur.execute(f"SELECT expires_at FROM {self._s}.idp_tokens WHERE key = %s", (key,))
                row = cur.fetchone()
                if row is not None and now <= row["expires_at"]:
                    return False
                cur.execute(
                    f"INSERT INTO {self._s}.idp_tokens (key, sealed, expires_at) VALUES (%s, '', %s) "
                    "ON CONFLICT (key) DO UPDATE SET sealed = EXCLUDED.sealed, expires_at = EXCLUDED.expires_at",
                    (key, now + ttl),
                )
                return True

    def store_idp_token(self, key: str, sealed: str, ttl: float) -> None:
        """Keep a sealed IdP refresh token under key (replacing any) for ttl seconds."""
        with self._lock:
            self._cleanup_expired()
            self._exec(
                "INSERT INTO {s}.idp_tokens (key, sealed, expires_at) VALUES (%s, %s, %s) "
                "ON CONFLICT (key) DO UPDATE SET sealed = EXCLUDED.sealed, expires_at = EXCLUDED.expires_at",
                (key, sealed, _mem._now() + ttl),
            )

    def get_idp_token(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._one("SELECT sealed, expires_at FROM {s}.idp_tokens WHERE key = %s", (key,))
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return row["sealed"]

    def pop_idp_token(self, key: str) -> Optional[str]:
        with self._lock:
            row = self._one("DELETE FROM {s}.idp_tokens WHERE key = %s RETURNING sealed, expires_at", (key,))
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return row["sealed"]

    # --- Pending upstream sign-ins ---

    def store_pending_login(self, login_state: str, data: dict, ttl: int) -> None:
        """Remember an /authorize request while the person signs in at the IdP.
        Capped at max_pending_logins (the oldest are evicted). Persisted, so
        the IdP's callback can land on any replica sharing this schema."""
        with self._lock:
            self._cleanup_expired()
            with self._tx() as cur:
                cur.execute(
                    f"INSERT INTO {self._s}.pending_logins (state_hash, data, expires_at) VALUES (%s, %s, %s) "
                    "ON CONFLICT (state_hash) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at",
                    (_hash(login_state), json.dumps(data), _mem._now() + ttl),
                )
                cur.execute(f"SELECT COUNT(*) AS n FROM {self._s}.pending_logins")
                count = cur.fetchone()["n"]
                if count > self.max_pending_logins:
                    cur.execute(
                        f"DELETE FROM {self._s}.pending_logins WHERE state_hash IN "
                        f"(SELECT state_hash FROM {self._s}.pending_logins ORDER BY expires_at ASC LIMIT %s)",
                        (count - self.max_pending_logins,),
                    )

    def pop_pending_login(self, login_state: str) -> Optional[dict]:
        """Return and consume a pending sign-in (single use). None if unknown or expired."""
        if not isinstance(login_state, str):
            return None
        with self._lock:
            row = self._one(
                "DELETE FROM {s}.pending_logins WHERE state_hash = %s RETURNING data, expires_at",
                (_hash(login_state),),
            )
        if row is None or _mem._now() > row["expires_at"]:
            return None
        return json.loads(row["data"])

    def close(self) -> None:
        """Close the connection. Like SQLiteOAuthStorage, a closed storage
        is not used again: later calls raise instead of reconnecting."""
        with self._lock:
            self._closed = True
            if self._conn is not None:
                self._conn.close()
