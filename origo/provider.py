import copy
import functools
import hashlib
import logging
import os
import sqlite3
import warnings
from typing import Iterable, Optional

from starlette.applications import Starlette
from starlette.routing import Route
from cryptography.hazmat.primitives.asymmetric import rsa

from .endpoints import (
    authorize,
    authorize_callback,
    jwks,
    oauth_metadata,
    protected_resource_metadata,
    register,
    token,
    userinfo,
)
from .middleware import OAuthMiddleware
from .idjag import ManagedSignIn
from .oidc import IdentityProvider
from .postgres_storage import PostgresOAuthStorage
from .sqlite_storage import SQLiteOAuthStorage
from .storage import OAuthStorage

# Distinguishes "storage_path not passed" (persist by default, at an
# automatically-derived path) from the explicit, permanent opt-out
# storage_path=None (always in-memory). A plain default of None could not
# make that distinction.
_AUTO_STORAGE_PATH = object()

logger = logging.getLogger("origo")

# Operational switch for the approve-only consent page; see
# allow_unauthenticated_consent in OAuthProvider's docstring.
CONSENT_ENV_VAR = "ORIGO_ALLOW_UNAUTHENTICATED_CONSENT"


# Domains where anyone can get a subdomain. A "*.<one of these>" CIMD pattern
# admits every tenant, i.e. anyone, so it is refused. Not exhaustive (the
# Public Suffix List is the full story); the README says so.
_SHARED_HOSTING_SUFFIXES = frozenset({
    "vercel.app", "github.io", "netlify.app", "pages.dev", "workers.dev",
    "herokuapp.com", "azurewebsites.net", "cloudfront.net", "appspot.com",
    "web.app", "firebaseapp.com", "onrender.com", "fly.dev", "glitch.me",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "repl.co",
    "amplifyapp.com", "gitlab.io", "deno.dev", "railway.app", "up.railway.app",
})


def _env_allows_unauthenticated_consent() -> bool:
    return os.environ.get(CONSENT_ENV_VAR, "").strip().lower() in ("1", "true", "yes", "on")


def _default_storage_dir() -> Optional[str]:
    """Directory persistent storage defaults into when storage_path isn't
    passed. ORIGO_STORAGE_PATH overrides it; set to the empty string, it
    forces in-memory storage without touching code (an operational opt-out
    alongside the code-level storage_path=None one)."""
    if "ORIGO_STORAGE_PATH" in os.environ:
        env_value = os.environ["ORIGO_STORAGE_PATH"]
        return env_value or None
    return ".origo"


def _default_storage_path(base_url: str, mcp_path: str) -> Optional[str]:
    """A default per-deployment file path, namespaced by the one pair of
    values that already identifies an OAuthProvider instance. Hashed rather
    than used verbatim so the path never embeds a public URL directly on
    disk, and so it's filesystem-safe regardless of what base_url looks like."""
    base_dir = _default_storage_dir()
    if base_dir is None:
        return None
    return os.path.join(base_dir, f"{_deployment_digest(base_url, mcp_path)}.db")


def _deployment_digest(base_url: str, mcp_path: str) -> str:
    return hashlib.sha256(f"{base_url}|{mcp_path}".encode()).hexdigest()[:16]


def _default_storage_schema(base_url: str, mcp_path: str) -> str:
    """The PostgreSQL schema origo keeps its tables in when storage_schema
    isn't passed: ORIGO_STORAGE_SCHEMA, else one per deployment, named by the
    same digest as the SQLite file, so two providers sharing a database never
    share clients or tokens."""
    return os.environ.get("ORIGO_STORAGE_SCHEMA") or f"origo_{_deployment_digest(base_url, mcp_path)}"


class OAuthProvider:
    """
    Drop-in OAuth 2.1 provider for MCP servers.

    Args:
        base_url:            Public base URL of your server (no trailing slash).
        clients:             Pre-registered {client_id: client_secret} dict.
                             Required when public_registration=False.
        client_redirect_uris: Optional {client_id: [redirect_uri, ...]} allowlist for
                             pre-registered clients. Exact-match, fail-closed. A
                             confidential (secret-holding) client may instead map to
                             the ANY_REDIRECT_URI sentinel ("any", as the bare string
                             or sole list element) to accept every redirect URI that
                             passes scheme validation — see the sentinel's docs in
                             origo.storage for the security trade-off. Rejected and
                             wildcard-accepted redirect URIs are logged on the
                             "origo" logger so their exact values can be collected
                             into an allowlist.
        public_registration: Allow dynamic client registration (DCR).
                             Default False.
        auto_approve:        Skip consent page, approve all valid clients.
                             Default False. Honoured only when unauthenticated
                             consent is allowed (see allow_unauthenticated_consent);
                             ignored with an identity_provider.
        token_ttl:           Access token lifetime in seconds. Default 3600.
                             With an identity_provider, keep this short: refresh
                             does not ask the IdP again, so a person disabled at
                             the IdP keeps their current access token until it
                             expires, and can refresh until the identity
                             provider's max_grant_age (counted from sign-in) runs
                             out or they fail its allow gate.
        refresh_token_ttl:   Refresh token lifetime in seconds. Default 30 days.
                             Refresh tokens are single-use and rotated on every
                             /token request (a new one is issued each time).
                             Replaying an already-used refresh token revokes
                             every token descended from the same grant.
        storage_path:        Path to a SQLite database file for persistent storage
                             (tokens, refresh tokens, and dynamically-registered
                             clients survive restarts — stored hashed, in a
                             0600-mode file — instead of living in memory; still
                             in-process, no extra service). When omitted (the
                             default), origo persists automatically to a path
                             derived from base_url/mcp_path under ./.origo (see
                             ORIGO_STORAGE_PATH in the README to relocate or
                             disable this without a code change). Pass
                             storage_path=None explicitly to force in-memory
                             storage regardless of that default.
        storage_url:         A postgresql:// URL (a SQLAlchemy driver suffix such as
                             +asyncpg is accepted and dropped): persist in that
                             database instead of a SQLite file, so replicas share
                             state and no volume is needed. Defaults to the
                             ORIGO_STORAGE_URL environment variable. Needs the
                             postgres extra. Exclusive with storage_path (an
                             explicit storage_path also overrides the variable).
                             A failure to connect raises (no in-memory fallback).
        storage_schema:      The PostgreSQL schema for origo's tables (created if
                             missing). Default ORIGO_STORAGE_SCHEMA, else
                             origo_<digest of base_url and mcp_path>. The
                             variable is process-wide: with two providers in one
                             process, pass storage_schema to each instead.
        client_ttl:          Lifetime in seconds for dynamically-registered clients
                             (via DCR /register or CIMD auto-registration). Default
                             None (no expiration). Pre-registered clients passed via
                             `clients=` are always permanent and unaffected.
        max_dynamic_clients: Maximum number of dynamically-registered clients (DCR
                             and CIMD) kept at once; registration attempts past the
                             cap are rejected (HTTP 429) until existing ones expire
                             via client_ttl. Default 1000. Pre-registered clients
                             passed via `clients=` don't count against this cap.
        mcp_path:            Path where MCP endpoint is mounted. Default "/mcp".
        scopes_supported:    OAuth scopes advertised to clients.
        resource_documentation: Optional protected resource documentation URL.
        user_email:          Optional static OIDC email claim for lightweight domain claiming.
        allow_private_cimd:  Allow CIMD client_id documents to be fetched from
                             private/loopback/link-local hosts. Off by default (SSRF
                             hardening) since client_id is attacker-controlled input.
                             Enable only when your CIMD documents are intentionally
                             served from inside your own network (e.g. an agent
                             deployment colocated with origo) — see README.
        custom_redirect_uri_schemes: Optional list of private-use URI schemes (RFC 8252
                             §7.1, e.g. ["myapp"]) to accept as redirect_uris during
                             dynamic (DCR/CIMD) client registration, for native/mobile
                             app clients. Off by default — an unconfigured scheme could
                             be claimed by another app on the same device, so schemes
                             must be declared explicitly by the operator.
        public_paths:        Application paths that skip token validation (exact
                             match; never the MCP endpoint).
        identity_provider:   An origo.IdentityProvider (upstream OIDC). When set,
                             /authorize always sends the person to sign in at the
                             IdP — the consent page and auto_approve are never used
                             — and tokens carry that person's sub/email/name/groups.
        allow_unauthenticated_consent: Without an identity_provider, /authorize
                             refuses (fails closed) unless this is enabled: the
                             approve/deny page authenticates nobody, so whoever
                             opens the authorize URL can approve. None (default)
                             reads the ORIGO_ALLOW_UNAUTHENTICATED_CONSENT env var
                             ("true" enables it); True/False override the env var.
                             When enabled, origo logs a warning at startup.
        cimd_allowed_clients: Optional allowlist for CIMD (URL client_id) clients:
                             exact client_id URLs ("https://claude.ai/oauth/...")
                             and/or host patterns ("claude.ai", "*.example.com").
                             None (default) accepts any CIMD client when
                             public_registration is on. When set, dynamic client
                             registration (/register) is turned off as well — it
                             would otherwise mint unlisted clients at will — and
                             already-registered CIMD clients not on the list are
                             refused. Pre-registered clients are unaffected.
        managed_sign_in:     An origo.ManagedSignIn: accept ID-JAG assertions from
                             one trusted issuer (claude.ai's managed authorization)
                             at /token as the jwt-bearer grant. Requires
                             identity_provider (the person is looked up there and
                             its allow gate applies) and cimd_allowed_clients (the
                             only clients that may present assertions). See
                             origo/idjag.py.
    """

    def __init__(
        self,
        base_url: str,
        clients: Optional[dict[str, str]] = None,
        client_redirect_uris: Optional[dict[str, list[str]]] = None,
        public_registration: bool = False,
        auto_approve: bool = False,
        token_ttl: int = 3600,
        refresh_token_ttl: int = 30 * 24 * 3600,
        client_ttl: Optional[int] = None,
        max_dynamic_clients: int = 1000,
        mcp_path: str = "/mcp",
        scopes_supported: Optional[list[str]] = None,
        resource_documentation: Optional[str] = None,
        user_email: Optional[str] = None,
        user_subject: Optional[str] = None,
        allow_private_cimd: bool = False,
        custom_redirect_uri_schemes: Optional[list[str]] = None,
        # New parameters go at the end: inserting one mid-signature would
        # silently rebind existing callers' positional arguments.
        storage_path: Optional[str] = _AUTO_STORAGE_PATH,
        public_paths: Optional[Iterable[str]] = None,
        identity_provider: Optional[IdentityProvider] = None,
        allow_unauthenticated_consent: Optional[bool] = None,
        cimd_allowed_clients: Optional[Iterable[str]] = None,
        managed_sign_in: Optional[ManagedSignIn] = None,
        storage_url: Optional[str] = None,
        storage_schema: Optional[str] = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.public_registration = public_registration
        self.auto_approve = auto_approve
        self.mcp_path = mcp_path
        self.scopes_supported = list(scopes_supported or [])
        self.resource_documentation = resource_documentation
        self.user_email = user_email
        self.user_subject = user_subject or user_email or "origo-user"
        self.allow_private_cimd = allow_private_cimd
        if identity_provider is not None and not isinstance(identity_provider, IdentityProvider):
            raise TypeError("identity_provider must be an origo.IdentityProvider")
        self.identity_provider = identity_provider
        self.allow_unauthenticated_consent = (
            _env_allows_unauthenticated_consent()
            if allow_unauthenticated_consent is None
            else bool(allow_unauthenticated_consent)
        )
        self.cimd_allowed_clients = self._normalize_cimd_allowed_clients(cimd_allowed_clients)
        if identity_provider is not None and public_registration and self.cimd_allowed_clients is None:
            # Refused, not warned: there is no consent screen behind an IdP,
            # and an IdP with a live SSO session signs the person in without
            # a click. Any self-registered client — DCR, or a CIMD document
            # the attacker hosts — could then send a victim an /authorize
            # link and collect a code carrying the victim's identity.
            raise ValueError(
                "OAuthProvider: identity_provider with public_registration=True requires "
                "cimd_allowed_clients — otherwise any self-registered client can collect "
                "codes for whoever has a live session at your IdP, without a click. List "
                "the connector platforms you use (e.g. ['claude.ai']), or pre-register "
                "clients with clients= and turn public_registration off."
            )
        if managed_sign_in is not None:
            if not isinstance(managed_sign_in, ManagedSignIn):
                raise TypeError("managed_sign_in must be an origo.ManagedSignIn")
            if identity_provider is None:
                raise ValueError(
                    "OAuthProvider: managed_sign_in requires identity_provider — an assertion only "
                    "names an email; the person is the identity provider's user with that email."
                )
            if not self.cimd_allowed_clients:
                raise ValueError(
                    "OAuthProvider: managed_sign_in requires cimd_allowed_clients (e.g. ['claude.ai']): "
                    "only listed CIMD clients may present assertions."
                )
        self.managed_sign_in = managed_sign_in
        self._seeded_client_ids = frozenset(clients or {})
        self._log_authorization_mode()

        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        if isinstance(custom_redirect_uri_schemes, str):
            raise TypeError("custom_redirect_uri_schemes must be a list of strings, not a single string")
        schemes = []
        for scheme in custom_redirect_uri_schemes or []:
            if not isinstance(scheme, str):
                raise TypeError("custom_redirect_uri_schemes must contain only strings")
            sanitized = scheme.rstrip(":/").lower()
            if sanitized:
                schemes.append(sanitized)
        self.custom_redirect_uri_schemes = frozenset(schemes)

        is_auto = storage_path is _AUTO_STORAGE_PATH
        resolved_path = _default_storage_path(self.base_url, self.mcp_path) if is_auto else storage_path

        def _memory_storage() -> OAuthStorage:
            return OAuthStorage(
                token_ttl=token_ttl,
                refresh_token_ttl=refresh_token_ttl,
                client_ttl=client_ttl,
                max_dynamic_clients=max_dynamic_clients,
            )

        if storage_url is not None and not is_auto:
            raise ValueError("OAuthProvider: pass storage_url or storage_path, not both")
        # The environment variable applies only where the code left storage
        # to its default: a storage_path the code passes (None included) wins,
        # and so does the documented in-memory opt-out ORIGO_STORAGE_PATH="",
        # so a test run that sets it stays off any database in the environment.
        memory_opt_out = os.environ.get("ORIGO_STORAGE_PATH") == ""
        resolved_url = storage_url if storage_url is not None else (
            (os.environ.get("ORIGO_STORAGE_URL") or None) if is_auto and not memory_opt_out else None
        )
        if storage_schema is not None and resolved_url is None:
            # Not an error: code that names its schema and takes the URL from
            # the environment must still start in a test run without one.
            warnings.warn(
                "OAuthProvider: storage_schema is ignored without storage_url / ORIGO_STORAGE_URL",
                UserWarning,
                stacklevel=2,
            )

        if resolved_url is not None:
            # A database URL is always an explicit request for persistence:
            # a failure to connect or create the schema raises rather than
            # degrading to memory, which would silently sign everyone out on
            # every restart and split state between replicas.
            self.storage = PostgresOAuthStorage(
                resolved_url,
                schema=storage_schema or _default_storage_schema(self.base_url, self.mcp_path),
                token_ttl=token_ttl,
                refresh_token_ttl=refresh_token_ttl,
                client_ttl=client_ttl,
                max_dynamic_clients=max_dynamic_clients,
            )
            if public_registration and client_ttl is None:
                warnings.warn(
                    "OAuthProvider: public_registration=True with persistent storage "
                    "and no client_ttl — dynamically-registered clients now survive "
                    "restarts, so once max_dynamic_clients is reached registration "
                    "stays blocked forever (a restart no longer clears it). Set "
                    "client_ttl so abandoned registrations expire.",
                    UserWarning,
                    stacklevel=2,
                )
        elif resolved_path is None:
            # Either an explicit storage_path=None (permanent code-level
            # opt-out) or the ORIGO_STORAGE_PATH="" operational opt-out.
            self.storage = _memory_storage()
        else:
            try:
                storage_dir = os.path.dirname(resolved_path)
                if storage_dir:
                    os.makedirs(storage_dir, exist_ok=True)
                self.storage = SQLiteOAuthStorage(
                    resolved_path,
                    token_ttl=token_ttl,
                    refresh_token_ttl=refresh_token_ttl,
                    client_ttl=client_ttl,
                    max_dynamic_clients=max_dynamic_clients,
                )
            except (OSError, sqlite3.Error) as exc:
                # OSError: can't create the directory, or open/create the
                # file (permissions, read-only fs). sqlite3.Error: the file
                # exists but isn't a usable database -- e.g. corrupt, a
                # non-SQLite file sitting at that path, or a locked file
                # SQLite can't get a handle on (sqlite3.DatabaseError /
                # OperationalError are not OSError subclasses).
                if not is_auto:
                    # storage_path was passed explicitly: persistence was
                    # requested, not merely defaulted, so a failure to
                    # provide it must not be silently downgraded.
                    raise
                warnings.warn(
                    f"OAuthProvider: could not initialize persistent storage at "
                    f"'{resolved_path}' ({exc}) — falling back to in-memory "
                    f"storage for this run (tokens will not survive a restart). "
                    f"Pass storage_path=None to choose in-memory storage "
                    f"deliberately and silence this warning, or fix/relocate the "
                    f"path via the ORIGO_STORAGE_PATH environment variable.",
                    UserWarning,
                    stacklevel=2,
                )
                self.storage = _memory_storage()
            else:
                if public_registration and client_ttl is None:
                    warnings.warn(
                        "OAuthProvider: public_registration=True with persistent storage "
                        "and no client_ttl — dynamically-registered clients now survive "
                        "restarts, so once max_dynamic_clients is reached registration "
                        "stays blocked forever (a restart no longer clears it). Set "
                        "client_ttl so abandoned registrations expire.",
                        UserWarning,
                        stacklevel=2,
                    )

        self.public_paths = self._normalize_public_paths(public_paths)

        if clients:
            self.storage.seed_clients(clients, client_redirect_uris)
        elif not public_registration:
            warnings.warn(
                "OAuthProvider: public_registration=False but no clients provided. "
                "No client will be able to authenticate.",
                UserWarning,
                stacklevel=2,
            )

        self._app = self._build_app()

    def _build_app(self) -> Starlette:
        routes = [
            Route("/.well-known/oauth-authorization-server", oauth_metadata, methods=["GET"]),
            Route("/.well-known/openid-configuration", oauth_metadata, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
            Route("/.well-known/jwks.json", jwks, methods=["GET"]),
            Route("/register", register, methods=["POST"]),
            Route("/authorize", authorize, methods=["GET", "POST"]),
            Route("/authorize/callback", authorize_callback, methods=["GET"]),
            Route("/token", token, methods=["POST"]),
            Route("/userinfo", userinfo, methods=["GET", "POST"]),
        ]

        # RFC 9728 §3.1: when the resource identifier has a path component, the
        # metadata lives at the well-known URI with that path *inserted after*
        # it — https://host/.well-known/oauth-protected-resource/mcp for a
        # resource at https://host/mcp. That is the URL a client constructs
        # from the resource identifier it was challenged with. Without this
        # route the request fell through to the mounted application and came
        # back 401 from OAuthMiddleware, so a client following the challenge
        # correctly was told to authenticate in order to discover how to
        # authenticate. Observed in production at
        # https://mcp.muutto365.fi/.well-known/oauth-protected-resource/mcp.
        #
        # Same handler and same document as the un-suffixed route: this adds a
        # spec-mandated address for the metadata, not a second version of it.
        if self._protected_resource_metadata_path != "/.well-known/oauth-protected-resource":
            routes.append(Route(
                self._protected_resource_metadata_path,
                protected_resource_metadata,
                methods=["GET"],
            ))

        app = Starlette(routes=routes)
        app.state.base_url = self.base_url
        app.state.mcp_path = self.mcp_path
        app.state.storage = self.storage
        app.state.public_registration = self.public_registration
        app.state.auto_approve = self.auto_approve
        app.state.scopes_supported = self.scopes_supported
        app.state.resource_documentation = self.resource_documentation
        app.state.user_email = self.user_email
        app.state.user_subject = self.user_subject
        app.state.allow_private_cimd = self.allow_private_cimd
        app.state.custom_redirect_uri_schemes = self.custom_redirect_uri_schemes
        app.state.private_key = self.private_key
        app.state.identity_provider = self.identity_provider
        app.state.allow_unauthenticated_consent = self.allow_unauthenticated_consent
        app.state.cimd_allowed_clients = self.cimd_allowed_clients
        app.state.managed_sign_in = self.managed_sign_in
        app.state.seeded_client_ids = self._seeded_client_ids
        return app

    def asgi_app(self) -> Starlette:
        """Return the OAuth ASGI app for mounting."""
        return self._app

    def verify_token(self, token: str, resource: Optional[str] = None) -> Optional[dict]:
        """Verify a bearer token. Returns metadata dict or None.

        The dict carries client_id, scope, resource and expires_at, and — for a
        token issued after upstream sign-in — the person: sub
        ("<issuer>|<idp sub>"), plus email, name and groups when the IdP
        provided them. A token no person signed in for has no sub: the static
        user_subject identifies nobody and is never reported as a person here.
        With ``IdentityProvider(extra_claims=...)``, ``idp_claims`` holds the
        configured id_token claims the IdP issued (absent when it issued none).
        """
        meta = self.storage.verify_token(token)
        if meta is None:
            return None
        if resource is not None and meta.get("resource") not in (None, resource):
            return None
        result = {k: v for k, v in meta.items() if k != "claims"}
        claims = meta.get("claims")
        if claims:
            for key in ("sub", "email", "name", "groups", "idp_claims"):
                if key in claims:
                    # A copy: the caller may mutate what it is handed.
                    result[key] = copy.deepcopy(claims[key])
        elif self.identity_provider is not None:
            # Issued before the IdP was configured (approve-only consent, read
            # back from persistent storage). Once people sign in, a token that
            # names no person must not keep working beside theirs.
            return None
        return result

    def _log_authorization_mode(self) -> None:
        """Say once, at startup, how /authorize will decide who gets a code."""
        if self.identity_provider is not None:
            ignored = [name for name, on in (
                ("auto_approve", self.auto_approve),
                ("allow_unauthenticated_consent", self.allow_unauthenticated_consent),
            ) if on]
            if ignored:
                logger.warning(
                    "OAuthProvider: identity_provider is configured, so /authorize always "
                    "requires upstream sign-in; %s ignored.", " and ".join(ignored),
                )
        elif self.allow_unauthenticated_consent:
            logger.warning(
                "OAuthProvider: unauthenticated consent is enabled (%s / "
                "allow_unauthenticated_consent) — the approve page authenticates "
                "nobody: whoever opens the authorize URL can approve%s. Configure "
                "identity_provider to sign people in instead.",
                CONSENT_ENV_VAR,
                ", and auto_approve skips even that" if self.auto_approve else "",
            )
        else:
            logger.warning(
                "OAuthProvider: no identity_provider and unauthenticated consent is "
                "disabled — /authorize will refuse every request (fail closed). Set "
                "%s=true (or allow_unauthenticated_consent=True) to keep the "
                "approve-only consent page, or configure identity_provider.",
                CONSENT_ENV_VAR,
            )

    @staticmethod
    def _normalize_cimd_allowed_clients(entries: Optional[Iterable[str]]) -> Optional[frozenset[str]]:
        if entries is None:
            return None
        if isinstance(entries, str):
            raise TypeError("cimd_allowed_clients must be a list of strings, not a single string")
        normalized = set()
        for entry in entries:
            if not isinstance(entry, str) or not entry:
                raise TypeError("cimd_allowed_clients entries must be non-empty strings")
            if "://" in entry and not entry.startswith("https://"):
                raise ValueError(f"cimd_allowed_clients URL entries must be https; got {entry!r}")
            if entry.startswith("*.") and len([label for label in entry[2:].rstrip(".").split(".") if label]) < 2:
                raise ValueError(
                    f"cimd_allowed_clients entry {entry!r} is a wildcard over a top-level domain; "
                    f"name a registrable domain (e.g. '*.example.com') or an exact host."
                )
            if entry.startswith("*.") and entry[2:].lower().rstrip(".") in _SHARED_HOSTING_SUFFIXES:
                raise ValueError(
                    f"cimd_allowed_clients entry {entry!r} admits every tenant of a shared hosting "
                    f"domain — anyone can publish a CIMD document under it. Name the exact host "
                    f"(e.g. 'myapp.{entry[2:]}') instead."
                )
            normalized.add(entry)
        return frozenset(normalized)

    def _normalize_public_paths(self, public_paths: Optional[Iterable[str]]) -> frozenset[str]:
        """Validate application-declared paths that skip token validation.

        The middleware protects everything it wraps, which is correct for the
        MCP endpoint and wrong for anything an unauthenticated caller is
        supposed to reach — a landing document at "/", a liveness probe, a
        machine-readable index. Without this the application has no way to say
        so, and its root answers a bare 401 to every visitor and every scanner.

        Matched exactly, never as a prefix, for the same reason _PUBLIC_PATHS
        is: a prefix rule turns "/x" into a bypass for "/x/../secret" and for
        anything that merely starts with it.

        Declaring a path here only *removes* authentication from it — it grants
        nothing and cannot widen a token's reach. The one genuinely dangerous
        mistake is naming the MCP endpoint itself, which would serve the whole
        protected resource unauthenticated, so that is refused outright rather
        than trusted to review.
        """
        if not public_paths:
            return frozenset()

        declared: set[str] = set()
        protected = self.mcp_path.strip("/")
        for raw in public_paths:
            if not isinstance(raw, str):
                raise TypeError(f"public_paths entries must be strings; got {type(raw).__name__}")
            if not raw.startswith("/"):
                raise ValueError(f"public_paths entries must be absolute paths starting with '/'; got {raw!r}")
            # Stored EXACTLY as configured, trailing slash and all. ASGI puts
            # the raw path in scope["path"], so "/health/" and "/health" are
            # different requests and the middleware compares them exactly.
            # Trimming the slash here silently exempted the wrong one: a
            # provider given "/health/" answered 401 to "/health/". The
            # application knows which of the two its route table actually
            # serves; this is not the place to guess, and normalising is how
            # the same mistake was made once already for mcp_path.
            #
            # The MCP guard below is the one comparison that ignores the
            # slash, because "/mcp" and "/mcp/" are the same resource for the
            # purpose of "do not exempt it".
            if protected and raw.strip("/") == protected:
                raise ValueError(
                    f"public_paths must not contain the MCP endpoint ({raw!r}) — that is the "
                    f"protected resource this middleware exists to guard, and exempting it would "
                    f"serve it to unauthenticated callers."
                )
            declared.add(raw)
        return frozenset(declared)

    @property
    def _protected_resource_metadata_path(self) -> str:
        """RFC 9728 §3.1 path-inserted metadata path, e.g. /.well-known/oauth-protected-resource/mcp.

        Only the *leading* separator is removed, so the two segments cannot
        concatenate into a double slash. A trailing slash is deliberately
        preserved: it is part of resource_identifier, so a client deriving
        this URL from a resource of https://host/mcp/ asks for
        …/oauth-protected-resource/mcp/, and a route registered without the
        slash does not answer it. Stripping both ends produced exactly that —
        307 from the bare app, and 401 from an OAuthMiddleware-wrapped one,
        which rejects on its exact `==` comparison before routing ever runs.

        When mcp_path is empty or "/" the resource identifier has no path
        component, RFC 9728 §3.1 does not apply, and this collapses to the
        un-suffixed path — _build_app checks for that and does not register a
        duplicate route.
        """
        suffix = self.mcp_path.lstrip("/")
        return f"/.well-known/oauth-protected-resource/{suffix}" if suffix else "/.well-known/oauth-protected-resource"

    @property
    def protected_resource_metadata_path(self) -> str:
        """Public alias of the above, used by OAuthMiddleware to leave this path unauthenticated."""
        return self._protected_resource_metadata_path

    @property
    def protected_resource_metadata_url(self) -> str:
        # Kept pointing at the un-suffixed URL: it is what this provider has
        # always advertised, both routes serve the same document, and changing
        # what goes into WWW-Authenticate is a behavioural change for existing
        # clients rather than the bug fix this is.
        return f"{self.base_url}/.well-known/oauth-protected-resource"

    @property
    def resource_identifier(self) -> str:
        return f"{self.base_url}{self.mcp_path}"

    def middleware(self):
        """Return a partial usable with Starlette's add_middleware.

        Usage: app.add_middleware(provider.middleware())
        """
        return functools.partial(OAuthMiddleware, provider=self)
