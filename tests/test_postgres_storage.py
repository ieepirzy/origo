"""PostgresOAuthStorage: what the shared parity tests (test_sqlite_storage.py,
test_refresh_reuse.py, parametrized over it) can't show — persistence across
instances, isolation between deployments, atomicity across processes,
reconnecting, and the provider's selection rules. Tests that need a database
skip without ORIGO_TEST_POSTGRES_URL (see conftest.pg_storage)."""

import threading
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from origo import OAuthProvider
from origo.postgres_storage import PostgresOAuthStorage, is_postgres_url, normalize_dsn
from origo.storage import FamilyRevokedError, OAuthStorage

from .conftest import PG_URL, _require_postgres, do_full_flow


# --- No database needed ---


@pytest.mark.parametrize(
    "url, expected",
    [
        ("postgresql://u:p@h/db", "postgresql://u:p@h/db"),
        ("postgres://u:p@h/db", "postgresql://u:p@h/db"),
        ("postgresql+asyncpg://u:p@h/db", "postgresql://u:p@h/db"),
        ("postgresql+psycopg://u:p@h:5432/db?sslmode=require", "postgresql://u:p@h:5432/db?sslmode=require"),
        ("  postgresql://u@h/db\n", "postgresql://u@h/db"),
    ],
)
def test_normalize_dsn(url, expected):
    assert normalize_dsn(url) == expected
    assert is_postgres_url(url)


@pytest.mark.parametrize("url", ["sqlite:///x.db", "mysql://h/db", "/data/origo.db", ""])
def test_non_postgres_url_refused(url):
    assert not is_postgres_url(url)
    with pytest.raises(ValueError, match="postgresql://"):
        normalize_dsn(url)


@pytest.mark.parametrize(
    "schema",
    ["", "Origo", "origo-x", "1origo", 'x"; DROP SCHEMA public; --', "a" * 64, "public", "information_schema", "pg_temp"],
)
def test_invalid_schema_name_refused_before_connecting(schema):
    # Port 9 on localhost: nothing listens; the name check must fire first.
    with pytest.raises(ValueError, match="storage_schema"):
        PostgresOAuthStorage("postgresql://u@127.0.0.1:9/db", schema=schema)


def test_storage_url_and_storage_path_together_refused(tmp_path):
    with pytest.raises(ValueError, match="not both"):
        OAuthProvider(
            base_url="http://testserver",
            clients={"c": "s"},
            storage_path=str(tmp_path / "o.db"),
            storage_url="postgresql://u@127.0.0.1:9/db",
        )


def test_storage_schema_without_url_warns_and_is_ignored():
    with pytest.warns(UserWarning, match="storage_schema is ignored"):
        provider = OAuthProvider(base_url="http://testserver", clients={"c": "s"}, storage_schema="origo_x")
    assert isinstance(provider.storage, OAuthStorage)


def test_url_options_are_kept(pg_storage):
    _require_postgres()
    sep = "&" if "?" in PG_URL else "?"
    storage = pg_storage(schema=pg_storage.schema)  # creates the schema
    url = f"{PG_URL}{sep}options=-c%20search_path%3Dkept"
    kept = PostgresOAuthStorage(url, schema=pg_storage.schema)
    with kept._connection().cursor() as cur:
        cur.execute("SHOW search_path")
        assert cur.fetchone()["search_path"] == "kept"
        cur.execute("SHOW lock_timeout")
        assert cur.fetchone()["lock_timeout"] == "5s"
    kept.close()
    storage.close()


def test_empty_storage_path_opt_out_wins_over_env_url(monkeypatch):
    # conftest sets ORIGO_STORAGE_PATH="": a database URL in the environment
    # must not pull a test run onto it. Unreachable, so using it would raise.
    monkeypatch.setenv("ORIGO_STORAGE_URL", "postgresql://u@127.0.0.1:9/db")
    provider = OAuthProvider(base_url="http://testserver", clients={"c": "s"})
    assert isinstance(provider.storage, OAuthStorage)


def test_explicit_storage_path_wins_over_env_url(monkeypatch):
    # The URL is unreachable: if it were used, construction would raise.
    monkeypatch.setenv("ORIGO_STORAGE_URL", "postgresql://u@127.0.0.1:9/db")
    provider = OAuthProvider(base_url="http://testserver", clients={"c": "s"}, storage_path=None)
    assert isinstance(provider.storage, OAuthStorage)


def test_unreachable_url_raises_instead_of_falling_back(monkeypatch):
    import psycopg

    monkeypatch.delenv("ORIGO_STORAGE_PATH")
    monkeypatch.setenv("ORIGO_STORAGE_URL", "postgresql://u@127.0.0.1:9/db")
    with pytest.raises(psycopg.OperationalError):
        OAuthProvider(base_url="http://testserver", clients={"c": "s"})


# --- Against a database ---


def test_schema_and_tables_created_idempotently(pg_storage):
    first = pg_storage()
    first.store_token("c")
    second = pg_storage()  # re-runs the DDL on an existing schema: a no-op
    with first._connection().cursor() as cur:
        cur.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = %s ORDER BY 1",
            (pg_storage.schema,),
        )
        tables = [r["table_name"] for r in cur.fetchall()]
    assert tables == [
        "clients",
        "codes",
        "consumed_refresh_tokens",
        "idp_tokens",
        "pending_logins",
        "refresh_tokens",
        "revoked_families",
        "tokens",
    ]
    assert second.store_token("c")


def test_nothing_lands_in_the_public_schema(pg_storage):
    storage = pg_storage()
    storage.store_token("c")
    with storage._connection().cursor() as cur:
        cur.execute(
            "SELECT count(*) AS n FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name IN ('tokens', 'codes', 'clients')"
        )
        assert cur.fetchone()["n"] == 0


def test_tokens_and_clients_survive_restart(pg_storage):
    storage = pg_storage()
    token = storage.store_token("c", resource="https://example.com/mcp", scope="s")
    refresh = storage.store_refresh_token("c", resource="https://example.com/mcp", scope="s")
    storage.register_client("dyn", "secret", ["https://example.com/cb"])
    storage.close()

    reopened = pg_storage()
    assert reopened.verify_token(token)["client_id"] == "c"
    assert reopened.exchange_refresh_token(refresh)["resource"] == "https://example.com/mcp"
    assert reopened.verify_client_secret("dyn", "secret")
    assert reopened.is_redirect_uri_allowed("dyn", "https://example.com/cb")


def test_seeded_clients_are_not_persisted(pg_storage):
    storage = pg_storage()
    storage.register_client("shared-id", "dynamic-secret")
    storage.seed_clients({"alice": "s1", "shared-id": "seeded"}, {"alice": ["https://example.com/cb"]})
    storage.close()
    reopened = pg_storage()
    assert reopened.client_exists("alice") is False
    # The shadowed dynamic client was deleted, not left to resurface.
    assert reopened.client_exists("shared-id") is False


def test_dynamic_client_cap(pg_storage):
    storage = pg_storage(max_dynamic_clients=2)
    storage.register_client("c1", "s1")
    storage.register_client("c2", "s2")
    with pytest.raises(ValueError, match="Maximum number of dynamic clients reached"):
        storage.register_client("c3", "s3")
    storage.register_client("c1", "s1-updated")  # re-registering is not a new client
    assert storage.verify_client_secret("c1", "s1-updated")


def test_no_plaintext_credentials_in_database(pg_storage):
    storage = pg_storage()
    storage.seed_clients({"alice": "seeded-secret-value"}, {"alice": ["https://example.com/cb"]})
    code = storage.store_code("c", "https://example.com/cb", "challenge")
    token = storage.store_token("c")
    refresh = storage.store_refresh_token("c")
    storage.register_client("dyn", "dynamic-secret-value", ["https://example.com/cb"])
    storage.store_pending_login("login-state-value", {"k": "v"}, ttl=60)

    dump = []
    with storage._connection().cursor() as cur:
        for table in ("clients", "codes", "tokens", "refresh_tokens", "pending_logins"):
            cur.execute(f'SELECT t::text AS row FROM "{pg_storage.schema}".{table} t')
            dump += [r["row"] for r in cur.fetchall()]
    dump = "\n".join(dump)
    for secret in (code, token, refresh, "dynamic-secret-value", "seeded-secret-value", "login-state-value"):
        assert secret not in dump


def test_deployments_sharing_a_database_are_isolated(pg_storage):
    a = pg_storage(schema=pg_storage.schema + "_a")
    b = pg_storage(schema=pg_storage.schema + "_b")
    token = a.store_token("c")
    a.register_client("dyn", "secret")
    assert a.verify_token(token) is not None
    assert b.verify_token(token) is None
    assert b.client_exists("dyn") is False


def test_code_redeemed_once_across_processes(pg_storage):
    """Many connections race to redeem one code: exactly one wins."""
    procs = [pg_storage() for _ in range(8)]
    code = procs[0].store_code("c", "https://example.com/cb", "challenge")
    results = []
    barrier = threading.Barrier(len(procs))

    def redeem(storage):
        barrier.wait()
        results.append(storage.exchange_code(code))

    threads = [threading.Thread(target=redeem, args=(p,)) for p in procs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r is not None for r in results) == 1


def test_refresh_token_exchanged_once_across_processes(pg_storage):
    """One exchange wins; every other one is a replay of a consumed token
    and revokes the family. That needs the consumed marker committed before
    a loser looks for it: the schema lock, not DELETE ... RETURNING alone."""
    procs = [pg_storage() for _ in range(8)]
    refresh = procs[0].store_refresh_token("c")
    results = []
    barrier = threading.Barrier(len(procs))

    def exchange(storage):
        barrier.wait()
        results.append(storage.exchange_refresh_token(refresh))

    threads = [threading.Thread(target=exchange, args=(p,)) for p in procs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    with pytest.raises(FamilyRevokedError):
        procs[0].store_refresh_token("c", family=winners[0]["family"])


def test_client_cap_holds_across_processes(pg_storage):
    procs = [pg_storage(max_dynamic_clients=3) for _ in range(8)]
    barrier = threading.Barrier(len(procs))
    outcomes = []

    def register(i, storage):
        barrier.wait()
        try:
            storage.register_client(f"c{i}", "s")
            outcomes.append(True)
        except ValueError:
            outcomes.append(False)

    threads = [threading.Thread(target=register, args=(i, p)) for i, p in enumerate(procs)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count(True) == 3


def test_claim_once_concurrently(pg_storage):
    procs = [pg_storage() for _ in range(8)]
    barrier = threading.Barrier(len(procs))
    results = []

    def claim(storage):
        barrier.wait()
        results.append(storage.claim_once("jti:race", ttl=60))

    threads = [threading.Thread(target=claim, args=(p,)) for p in procs]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_client_ttl_expiry_and_cap(pg_storage):
    storage = pg_storage(client_ttl=1, max_dynamic_clients=1)
    storage.register_client("old", "s")
    with patch("origo.storage._now", return_value=9999999999.0):
        assert storage.client_exists("old") is False
        # The expired client holds no slot, even before any sweep has run.
        storage.register_client("new", "s")
        assert storage.client_exists("new")


def test_nul_in_client_id_is_unknown_not_an_error(pg_storage):
    storage = pg_storage()
    assert storage.client_exists("a\x00b") is False
    assert storage.verify_client_secret("a\x00b", "s") is False
    with pytest.raises(ValueError):
        storage.register_client("a\x00b", "s")


def test_closed_storage_is_not_reopened(pg_storage):
    storage = pg_storage()
    storage.close()
    with pytest.raises(RuntimeError, match="closed"):
        storage.verify_token("x")


def test_existing_schema_needs_no_database_create(pg_storage):
    """A role with rights on an existing schema only (no CREATE on the
    database) can start: origo skips CREATE SCHEMA when it exists."""
    import psycopg

    pg_storage().close()  # the schema now exists
    role = f"origo_lp_{pg_storage.schema[-12:]}"
    s = pg_storage.schema
    with psycopg.connect(PG_URL, autocommit=True) as admin:
        admin.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'pw'")
        try:
            admin.execute(f'GRANT USAGE, CREATE ON SCHEMA "{s}" TO {role}')
            admin.execute(f'GRANT ALL ON ALL TABLES IN SCHEMA "{s}" TO {role}')
            info = admin.info
            url = f"postgresql://{role}:pw@{info.host}:{info.port}/{info.dbname}"
            limited = PostgresOAuthStorage(url, schema=s)
            assert limited.verify_token(limited.store_token("c"))["client_id"] == "c"
            limited.close()
        finally:
            admin.execute(f'REVOKE ALL ON ALL TABLES IN SCHEMA "{s}" FROM {role}')
            admin.execute(f'REVOKE ALL ON SCHEMA "{s}" FROM {role}')
            admin.execute(f"DROP ROLE {role}")


def test_cross_process_race_cannot_outlive_revocation(pg_storage):
    """As test_sqlite_cross_process_race_cannot_outlive_revocation: A exchanges,
    B replays (family revoked), then A must not mint replacements."""
    proc_a, proc_b = pg_storage(), pg_storage()
    stolen = proc_a.store_refresh_token("c")
    entry = proc_a.exchange_refresh_token(stolen)
    assert proc_b.exchange_refresh_token(stolen) is None
    with pytest.raises(FamilyRevokedError):
        proc_a.store_refresh_token("c", family=entry["family"])
    with pytest.raises(FamilyRevokedError):
        proc_a.store_token("c", family=entry["family"])


def test_pending_login_consumed_once_across_processes(pg_storage):
    a, b = pg_storage(), pg_storage()
    a.store_pending_login("state", {"client_id": "c"}, ttl=60)
    assert b.pop_pending_login("state") == {"client_id": "c"}
    assert a.pop_pending_login("state") is None


def test_claim_once_across_processes(pg_storage):
    a, b = pg_storage(), pg_storage()
    assert a.claim_once("jti:1", ttl=60) is True
    assert b.claim_once("jti:1", ttl=60) is False


def test_reconnects_after_the_connection_is_lost(pg_storage):
    import psycopg

    storage = pg_storage()
    token = storage.store_token("c")
    pid = storage._connection().info.backend_pid
    with psycopg.connect(PG_URL, autocommit=True) as admin:
        admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
    # The call that finds the connection dead fails; the next reconnects.
    with pytest.raises(psycopg.OperationalError):
        storage.verify_token(token)
    assert storage.verify_token(token)["client_id"] == "c"


# --- Provider integration ---


def _provider(**kwargs):
    return OAuthProvider(
        base_url="http://testserver",
        clients={"test-client": "test-secret"},
        client_redirect_uris={"test-client": ["https://example.com/cb"]},
        auto_approve=True,
        **kwargs,
    )


async def test_provider_uses_env_url_and_survives_restart(pg_storage, monkeypatch):
    _require_postgres()
    monkeypatch.delenv("ORIGO_STORAGE_PATH")
    monkeypatch.setenv("ORIGO_STORAGE_URL", PG_URL.replace("postgresql://", "postgresql+asyncpg://", 1))
    monkeypatch.setenv("ORIGO_STORAGE_SCHEMA", pg_storage.schema)
    provider = _provider()
    assert isinstance(provider.storage, PostgresOAuthStorage)
    assert provider.storage.schema == pg_storage.schema
    async with AsyncClient(transport=ASGITransport(app=provider.asgi_app()), base_url="http://testserver") as client:
        access_token = await do_full_flow(client, provider, "test-client", "test-secret")
    provider.storage.close()

    restarted = _provider()
    assert restarted.verify_token(access_token)["client_id"] == "test-client"
    restarted.storage.close()


def test_provider_default_schema_is_per_deployment(pg_storage):
    _require_postgres()
    a = OAuthProvider(base_url="http://a.example", clients={"c": "s"}, storage_url=PG_URL)
    b = OAuthProvider(base_url="http://b.example", clients={"c": "s"}, storage_url=PG_URL)
    pg_storage.schemas.update({a.storage.schema, b.storage.schema})
    assert a.storage.schema.startswith("origo_") and len(a.storage.schema) == len("origo_") + 16
    assert a.storage.schema != b.storage.schema
    a.storage.close()
    b.storage.close()


def test_provider_warns_on_public_registration_without_client_ttl(pg_storage):
    _require_postgres()
    with pytest.warns(UserWarning, match="client_ttl"):
        provider = OAuthProvider(
            base_url="http://testserver",
            public_registration=True,
            storage_url=PG_URL,
            storage_schema=pg_storage.schema,
        )
    provider.storage.close()
