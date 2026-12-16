"""ChatGPT as a CIMD client: its real metadata documents' shape (fetched
2026-12-16), RFC 9207 issuer identification, and the OpenID Connect surface it
reads. FakeIdP plays Keycloak; nothing touches the network."""

import base64
import json
from urllib.parse import parse_qs, urlparse

import pytest
from httpx import ASGITransport, AsyncClient

from origo import OAuthProvider
from origo.oidc import IdentityError

from .test_idjag import CLAUDE, FakeIssuer, FakeKeycloak
from .test_idjag import make_provider as make_managed_provider
from .test_oidc import BASE, FakeIdP, make_idp, make_pkce_pair

CHATGPT = "https://chatgpt.com/oauth/client.json"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
CHATGPT_CIMD = {
    "client_id": CHATGPT,
    "client_name": "ChatGPT",
    "redirect_uris": [CHATGPT_REDIRECT],
    "token_endpoint_auth_method": "private_key_jwt",
    "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
    "grant_types": ["authorization_code", "refresh_token", JWT_BEARER],
    "response_types": ["code"],
    "token_endpoint_auth_signing_alg": "RS256",
    "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
}


@pytest.fixture(autouse=True)
def _no_consent_opt_in(monkeypatch):
    monkeypatch.delenv("ORIGO_ALLOW_UNAUTHENTICATED_CONSENT", raising=False)


@pytest.fixture
def documents(monkeypatch):
    docs = {CHATGPT: dict(CHATGPT_CIMD)}
    monkeypatch.setattr(
        "origo.endpoints._fetch_client_metadata_document",
        lambda client_id, allow_private_hosts=False: docs.get(client_id),
    )
    return docs


def provider_for(fake, **kwargs):
    return OAuthProvider(**{
        "base_url": BASE, "identity_provider": make_idp(fake), "public_registration": True,
        "cimd_allowed_clients": [CLAUDE, CHATGPT], "storage_path": None, **kwargs,
    })


def open_client(provider):
    return AsyncClient(transport=ASGITransport(app=provider.asgi_app()), base_url=BASE)


async def authorize(client, client_id=CHATGPT, redirect_uri=CHATGPT_REDIRECT, scope="openid email", **extra):
    verifier, challenge = make_pkce_pair()
    resp = await client.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s",
        "resource": f"{BASE}/mcp", "scope": scope, **extra,
    })
    return resp, verifier


def query(resp) -> dict:
    return {k: v for k, v in parse_qs(urlparse(resp.headers["location"]).query).items()}


def id_token_claims(body) -> dict:
    return json.loads(base64.urlsafe_b64decode(body["id_token"].split(".")[1] + "=="))


async def redeem(client, fake, **extra) -> dict:
    """A whole sign-in as ChatGPT; the /token answer."""
    resp, verifier = await authorize(client, **extra)
    cb = await client.get("/authorize/callback", params=fake.sign_in(resp.headers["location"]))
    token = await client.post("/token", data={
        "grant_type": "authorization_code", "client_id": CHATGPT, "code": query(cb)["code"][0],
        "code_verifier": verifier, "redirect_uri": CHATGPT_REDIRECT, "resource": f"{BASE}/mcp",
    })
    assert token.status_code == 200, token.text
    return token.json()


async def test_the_id_token_returns_the_clients_nonce(documents):
    fake = FakeIdP()
    provider = provider_for(fake)
    async with open_client(provider) as client:
        body = await redeem(client, fake, nonce="client-nonce")
        assert id_token_claims(body)["nonce"] == "client-nonce"
        # It belongs to that one id_token, not to the grant.
        assert "client-nonce" not in json.dumps(provider.storage.verify_token(body["access_token"]))
        refreshed = await client.post("/token", data={
            "grant_type": "refresh_token", "client_id": CHATGPT, "refresh_token": body["refresh_token"],
        })
        assert "nonce" not in id_token_claims(refreshed.json())
        assert "nonce" not in id_token_claims(await redeem(client, fake))


async def test_an_unreachable_idp_names_the_issuer(documents):
    def down(url, *args, **kwargs):
        raise IdentityError(f"{url} unreachable", error="temporarily_unavailable")

    idp = make_idp(FakeIdP())
    idp.fetch_json = down
    async with open_client(provider_for(FakeIdP(), identity_provider=idp)) as client:
        resp, _ = await authorize(client)
    assert query(resp)["error"] == ["temporarily_unavailable"]
    assert query(resp)["iss"] == [BASE]


async def test_email_is_advertised_only_when_the_idp_is_asked_for_it():
    provider = provider_for(FakeIdP(), identity_provider=make_idp(FakeIdP(), scopes=["openid", "profile"]))
    async with open_client(provider) as client:
        doc = (await client.get("/.well-known/openid-configuration")).json()
    assert doc["scopes_supported"] == ["openid"]


@pytest.mark.parametrize("granted, expected", [
    ("openid email", "openid email"), ("openid", "openid"), ("mcp", None), ("", None),
])
async def test_managed_sign_in_survives_the_default_scopes(documents, granted, expected):
    issuer = FakeIssuer()
    provider = make_managed_provider(
        issuer, FakeKeycloak(), cimd_allowed_clients=[CLAUDE, CHATGPT], scopes_supported=None)
    async with open_client(provider) as client:
        resp = await client.post("/token", data={
            "grant_type": JWT_BEARER, "client_id": CHATGPT, "scope": "openid email",
            "assertion": issuer.assertion(client_id=CHATGPT, scope=granted),
        })
    assert resp.status_code == 200, resp.text
    assert resp.json().get("scope") == expected


async def test_chatgpt_signs_in_and_refreshes_as_a_public_client(documents):
    fake = FakeIdP()
    async with open_client(provider_for(fake)) as client:
        resp, verifier = await authorize(client)
        assert resp.status_code == 302, resp.text
        cb = await client.get("/authorize/callback", params=fake.sign_in(resp.headers["location"]))
        assert cb.headers["location"].startswith(CHATGPT_REDIRECT + "?")
        params = query(cb)
        assert params["iss"] == [BASE]

        token = await client.post("/token", data={
            "grant_type": "authorization_code", "client_id": CHATGPT, "code": params["code"][0],
            "code_verifier": verifier, "redirect_uri": CHATGPT_REDIRECT, "resource": f"{BASE}/mcp",
        })
        assert token.status_code == 200, token.text
        body = token.json()
        header = json.loads(base64.urlsafe_b64decode(body["id_token"].split(".")[0] + "=="))
        keys = (await client.get("/.well-known/jwks.json")).json()["keys"]
        assert [k["kid"] for k in keys] == [header["kid"]]

        info = await client.get("/userinfo", headers={"Authorization": f"Bearer {body['access_token']}"})
        assert info.json()["email"] == "ada@muutto365.fi"
        assert info.json()["email_verified"] is True

        refreshed = await client.post("/token", data={
            "grant_type": "refresh_token", "client_id": CHATGPT, "refresh_token": body["refresh_token"],
        })
        assert refreshed.status_code == 200, refreshed.text


@pytest.mark.parametrize("change", [
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"]},
    # The plural list governs even where the singular field says none.
    {"token_endpoint_auth_methods_supported": ["private_key_jwt"], "token_endpoint_auth_method": "none"},
    {"token_endpoint_auth_methods_supported": "none"},
    {"token_endpoint_auth_methods_supported": []},
    {"token_endpoint_auth_methods_supported": [["none"]]},
])
async def test_a_document_without_the_public_method_is_refused_by_name(documents, change):
    documents[CHATGPT].update(change)
    async with open_client(provider_for(FakeIdP())) as client:
        resp, _ = await authorize(client)
    assert resp.status_code == 401
    assert "auth method" in resp.json()["error_description"]


async def test_a_binding_singular_method_is_still_refused(documents):
    del documents[CHATGPT]["token_endpoint_auth_methods_supported"]
    async with open_client(provider_for(FakeIdP())) as client:
        resp, _ = await authorize(client)
    assert resp.status_code == 401


async def test_listing_the_stable_client_admits_no_other_chatgpt_connector(documents):
    other = "https://chatgpt.com/oauth/abc123/client.json"
    redirect = "https://chatgpt.com/connector/oauth/abc123"
    documents[other] = {**CHATGPT_CIMD, "client_id": other, "redirect_uris": [redirect]}
    async with open_client(provider_for(FakeIdP())) as client:
        resp, _ = await authorize(client, client_id=other, redirect_uri=redirect)
    assert resp.status_code == 401
    assert resp.json()["error_description"] == "Client is not allowed."


async def test_error_responses_name_the_issuer_too(documents):
    fake = FakeIdP()
    async with open_client(provider_for(fake)) as client:
        resp, _ = await authorize(client)
        state = query(resp)["state"][0]
        cb = await client.get("/authorize/callback", params={"error": "access_denied", "state": state})
    assert query(cb)["error"] == ["access_denied"]
    assert query(cb)["iss"] == [BASE]


@pytest.mark.parametrize("approved", ["true", "false"])
async def test_the_consent_path_names_the_issuer(approved):
    provider = OAuthProvider(
        base_url=BASE, clients={"c": "s"}, client_redirect_uris={"c": ["https://example.com/cb"]},
        allow_unauthenticated_consent=True, storage_path=None,
    )
    _, challenge = make_pkce_pair()
    async with open_client(provider) as client:
        client.cookies.set("__Host-origo_csrf", "t")
        resp = await client.post("/authorize", data={
            "response_type": "code", "client_id": "c", "redirect_uri": "https://example.com/cb",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": "s",
            "csrf_token": "t", "approved": approved,
        })
    assert resp.status_code == 302, resp.text
    assert query(resp)["iss"] == [BASE]


async def test_discovery_promises_the_issuer_and_the_oidc_scopes():
    async with open_client(provider_for(FakeIdP())) as client:
        for path in ("oauth-authorization-server", "openid-configuration"):
            doc = (await client.get(f"/.well-known/{path}")).json()
            assert doc["issuer"] == BASE
            assert doc["authorization_response_iss_parameter_supported"] is True
            assert doc["scopes_supported"] == ["openid", "email"]
        resource = (await client.get("/.well-known/oauth-protected-resource")).json()
    assert resource["authorization_servers"] == [BASE]
    assert resource["scopes_supported"] == ["openid", "email"]


async def test_default_scopes_are_advertised_not_enforced(documents):
    async with open_client(provider_for(FakeIdP())) as client:
        resp, _ = await authorize(client, scope="openid something-else")
    assert resp.status_code == 302, resp.text


async def test_operator_scopes_win_and_no_idp_means_none():
    async with open_client(provider_for(FakeIdP(), scopes_supported=["mcp"])) as client:
        doc = (await client.get("/.well-known/openid-configuration")).json()
    assert doc["scopes_supported"] == ["mcp"]
    async with open_client(OAuthProvider(base_url=BASE, clients={"c": "s"}, storage_path=None)) as client:
        doc = (await client.get("/.well-known/openid-configuration")).json()
    assert "scopes_supported" not in doc


async def test_each_signing_key_has_its_own_id():
    kids = set()
    for _ in range(2):
        async with open_client(provider_for(FakeIdP())) as client:
            kids.add((await client.get("/.well-known/jwks.json")).json()["keys"][0]["kid"])
    assert len(kids) == 2


async def test_chatgpt_cannot_redeem_an_assertion_minted_for_claude(documents):
    issuer = FakeIssuer()
    provider = make_managed_provider(issuer, FakeKeycloak(), cimd_allowed_clients=[CLAUDE, CHATGPT])
    async with open_client(provider) as client:
        refused = await client.post("/token", data={
            "grant_type": JWT_BEARER, "client_id": CHATGPT, "assertion": issuer.assertion(client_id=CLAUDE),
        })
        # The control: the same caller with an assertion of its own gets through.
        own = await client.post("/token", data={
            "grant_type": JWT_BEARER, "client_id": CHATGPT, "assertion": issuer.assertion(client_id=CHATGPT),
        })
    assert refused.json()["error"] == "invalid_grant"
    assert own.status_code == 200, own.text
