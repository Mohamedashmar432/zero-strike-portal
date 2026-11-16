"""Workspace AI provider allowlist (enforced at call time) and hosted-provider base_url pinning."""

import pytest
from fastapi import HTTPException

from app.services import ai_provider_config_service as svc
from app.services import workspace_settings_service
from tests.test_auth_flow import register_and_login
from tests.test_users import _admin_headers

AI_SETTINGS = "/api/v1/ai/settings"
PROVIDERS = "/api/v1/ai/providers"


async def _mk(provider, name=None, **kw):
    return await svc.create_config(
        name=name or provider, provider=provider, model_name="m", base_url=kw.get("base_url"),
        temperature=0.0, api_key="sk-x", created_by="u",
    )


async def _allow(allowed):
    await workspace_settings_service.update_workspace_settings(allowed_ai_providers=allowed)


def test_resolve_skips_disallowed_and_none_is_unrestricted(client):
    import asyncio

    async def run():
        a = await _mk("openai")
        b = await _mk("anthropic")
        assert {c.provider for c in await svc.resolve_failover_configs(None)} == {"openai", "anthropic"}
        await _allow(["anthropic"])
        assert [c.provider for c in await svc.resolve_failover_configs(None)] == ["anthropic"]
        # The active config (openai) is disallowed: treated as no active provider.
        assert a.is_active
        assert await svc.resolve_active_config(None) is None
        assert await svc.ai_ready(None) is False
        await _allow(["gemini"])
        assert await svc.resolve_failover_configs(None) == []
        await _allow(None)
        assert len(await svc.resolve_failover_configs(None)) == 2
        assert b.id  # stored configs were never deleted

    asyncio.run(run())


def test_create_and_activate_refused_for_disallowed_provider(client):
    import asyncio

    async def run():
        await _mk("anthropic")
        c2 = await _mk("openai")
        await _allow(["anthropic"])
        with pytest.raises(HTTPException) as e:
            await _mk("openai", name="again")
        assert e.value.status_code == 409 and "workspace policy" in e.value.detail
        with pytest.raises(HTTPException) as e:
            await svc.set_active(str(c2.id))
        assert e.value.status_code == 409
        # the refused activation did not switch off the live provider
        assert (await svc.get_active_config()).provider == "anthropic"

    asyncio.run(run())


def test_settings_api_allowlist_validation_and_blocked_flag(client):
    admin = _admin_headers(client, email="allow-admin@zerostrike.dev")
    r = client.post(PROVIDERS, json={"name": "O", "provider": "openai", "model_name": "gpt-4o", "api_key": "k"}, headers=admin)
    assert r.status_code == 201

    assert client.put(AI_SETTINGS, json={"allowed_ai_providers": []}, headers=admin).status_code == 422
    r = client.put(AI_SETTINGS, json={"allowed_ai_providers": ["anthropic"]}, headers=admin)
    assert r.status_code == 200 and r.json()["allowed_ai_providers"] == ["anthropic"]
    assert client.get(AI_SETTINGS, headers=admin).json()["allowed_ai_providers"] == ["anthropic"]
    # byok flag untouched by a partial update
    assert r.json()["project_byok_enabled"] is False

    listed = client.get(PROVIDERS, headers=admin).json()
    assert listed[0]["blocked_by_policy"] is True

    r = client.post(
        PROVIDERS, json={"name": "O2", "provider": "openai", "model_name": "gpt-4o", "api_key": "k"}, headers=admin
    )
    assert r.status_code == 409

    r = client.put(AI_SETTINGS, json={"allowed_ai_providers": None}, headers=admin)
    assert r.json()["allowed_ai_providers"] is None
    assert client.get(PROVIDERS, headers=admin).json()[0]["blocked_by_policy"] is False


def test_non_admin_cannot_change_allowlist(client):
    user = register_and_login(client, email="allow-user@zerostrike.dev")
    r = client.put(
        AI_SETTINGS,
        json={"allowed_ai_providers": ["openai"]},
        headers={"Authorization": f"Bearer {user['access_token']}"},
    )
    assert r.status_code == 403


def test_hosted_base_url_pinned_to_official_host(client):
    import asyncio

    async def run():
        with pytest.raises(HTTPException) as e:
            await _mk("openai", base_url="https://evil.example.com/v1")
        assert e.value.status_code == 422 and "official host" in e.value.detail
        ok = await _mk("anthropic", base_url="https://api.anthropic.com")
        assert ok.base_url == "https://api.anthropic.com"
        # the existing private-IP guard still fires on an otherwise-pinned scheme
        with pytest.raises(HTTPException):
            await _mk("groq", base_url="https://127.0.0.1/v1")
        # self-hosted providers keep arbitrary URLs
        await _mk("lmstudio", base_url="http://10.0.0.5:1234/v1")

    asyncio.run(run())
