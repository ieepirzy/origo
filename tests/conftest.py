import base64
import hashlib
import os
import secrets

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from origo import OAuthProvider


@pytest.fixture(autouse=True)
def _default_storage_off(monkeypatch):
    """origo now persists by default when storage_path is omitted, namespaced
    by base_url+mcp_path — and this suite's fixtures below construct many
    providers that share the same base_url/mcp_path across unrelated tests
    (by design, to test the same "deployment" shape repeatedly). Without this,
    every test in the suite would share one SQLite file on disk and leak
    client/token state across tests. ORIGO_STORAGE_PATH="" restores in-memory
    storage for any provider built without an explicit storage_path; tests
    that want to exercise real persistence pass storage_path explicitly,
    which always overrides this."""
    monkeypatch.setenv("ORIGO_STORAGE_PATH", "")
    # A database URL in the developer's or CI's environment would otherwise
    # win over the line above and point the whole suite at that database.
    monkeypatch.delenv("ORIGO_STORAGE_URL", raising=False)
    monkeypatch.delenv("ORIGO_STORAGE_SCHEMA", raising=False)


@pytest.fixture(autouse=True)
def _unauthenticated_consent_on(monkeypatch):
    """Since 0.4.0, /authorize fails closed without an identity provider
    unless approve-only consent is explicitly enabled. Nearly every test in
    this suite exercises the consent / auto_approve flow itself, so the suite
    opts in the same way an upgrading deployment does — through the env var.
    Tests of the fail-closed default and of upstream sign-in (test_oidc.py)
    delete it again."""
    monkeypatch.setenv("ORIGO_ALLOW_UNAUTHENTICATED_CONSENT", "true")


@pytest.fixture
def provider_private():
    return OAuthProvider(
        base_url="http://testserver",
        clients={"test-client": "test-secret"},
        client_redirect_uris={"test-client": ["https://example.com/cb", "https://example.com/cb?existing=1"]},
        auto_approve=True,
    )


@pytest.fixture
def provider_public():
    return OAuthProvider(
        base_url="http://testserver",
        public_registration=True,
        auto_approve=True,
    )


@pytest_asyncio.fixture
async def client_private(provider_private):
    async with AsyncClient(
        transport=ASGITransport(app=provider_private.asgi_app()),
        base_url="http://testserver",
    ) as client:
        yield client, provider_private


@pytest_asyncio.fixture
async def client_public(provider_public):
    async with AsyncClient(
        transport=ASGITransport(app=provider_public.asgi_app()),
        base_url="http://testserver",
    ) as client:
        yield client, provider_public


def make_pkce_pair():
    verifier = secrets.token_urlsafe(32)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return verifier, challenge


async def do_full_flow(client, provider, client_id, client_secret, redirect_uri="https://example.com/cb"):
    verifier, challenge = make_pkce_pair()
    resp = await client.get("/authorize", params={
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "xyz",
        "response_type": "code",
    }, follow_redirects=False)
    assert resp.status_code == 302
    location = resp.headers["location"]
    code = dict(p.split("=") for p in location.split("?", 1)[1].split("&"))["code"]

    resp = await client.post("/token", data={
        "grant_type": "authorization_code",
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "code_verifier": verifier,
        "redirect_uri": redirect_uri,
    })
    assert resp.status_code == 200
    return resp.json()["access_token"]


# --- PostgreSQL backend ---

# A database the suite may create and drop schemas in. Unset, the PostgreSQL
# tests skip; CI sets it, and ORIGO_REQUIRE_POSTGRES_TESTS=1 there turns a
# skip into a failure so a broken service container can't pass silently.
PG_URL = os.environ.get("ORIGO_TEST_POSTGRES_URL")


def _require_postgres():
    if PG_URL:
        return
    if os.environ.get("ORIGO_REQUIRE_POSTGRES_TESTS") == "1":
        pytest.fail("ORIGO_REQUIRE_POSTGRES_TESTS=1 but ORIGO_TEST_POSTGRES_URL is not set")
    pytest.skip("ORIGO_TEST_POSTGRES_URL not set")


@pytest.fixture
def pg_storage():
    """Factory for PostgresOAuthStorage. Every storage it makes in one test
    shares a fresh schema (as two processes of one deployment would) unless
    given schema=; every schema it used is dropped afterwards."""
    _require_postgres()
    import psycopg

    from origo.postgres_storage import PostgresOAuthStorage

    default_schema = f"origo_test_{secrets.token_hex(6)}"
    schemas = {default_schema}
    made = []

    def make(**kwargs):
        schema = kwargs.pop("schema", default_schema)
        schemas.add(schema)
        storage = PostgresOAuthStorage(PG_URL, schema=schema, **kwargs)
        made.append(storage)
        return storage

    make.schema = default_schema
    make.schemas = schemas
    yield make
    for storage in made:
        storage.close()
    with psycopg.connect(PG_URL, autocommit=True) as conn:
        for schema in schemas:
            conn.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
