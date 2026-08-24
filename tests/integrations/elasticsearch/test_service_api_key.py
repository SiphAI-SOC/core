from unittest.mock import AsyncMock, MagicMock

import pytest
from elasticsearch._async.client import SecurityClient

from src.integrations.elasticsearch.service import (
    CASE_API_KEY_ENV_VAR,
    CASE_API_KEY_NAME,
    ElasticsearchService,
    _persist_env_var,
)


@pytest.fixture
def service() -> ElasticsearchService:
    svc = ElasticsearchService(settings=MagicMock())
    svc.settings.elasticsearch_case_api_key = None
    # spec= locks the mock to the real client surface: calling a method that
    # does not exist on the ES security client now fails the test with
    # AttributeError instead of silently passing (regression guard).
    # Note: spec the SecurityClient, not AsyncElasticsearch — `security` is an
    # instance attribute created in __init__, so it is invisible to dir() of
    # the class and a class-level spec would block legitimate access.
    svc.client = MagicMock()
    svc.client.security = MagicMock(spec=SecurityClient)
    svc.client.security.get_api_key = AsyncMock(return_value={"api_keys": []})
    svc.client.security.invalidate_api_key = AsyncMock()
    svc.client.security.create_api_key = AsyncMock(return_value={"encoded": "enc-123"})
    return svc


class TestEnsureCaseApiKey:
    async def test_existing_key_returned_without_creation(self, service):
        service.settings.elasticsearch_case_api_key = "already-set"

        result = await service.ensure_case_api_key()

        assert result == "already-set"
        service.client.security.create_api_key.assert_not_called()
        service.client.security.get_api_key.assert_not_called()

    async def test_creates_restricted_key_and_persists_env(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

        result = await service.ensure_case_api_key()

        assert result == "enc-123"
        _, kwargs = service.client.security.create_api_key.call_args
        role = kwargs["role_descriptors"][CASE_API_KEY_NAME]
        assert kwargs["name"] == CASE_API_KEY_NAME
        assert role["cluster"] == []
        index_rule = role["indices"][0]
        assert sorted(index_rule["names"]) == [".cases-attachments", ".kibana_alerting_cases_*"]
        assert index_rule["privileges"] == ["read", "write", "create_index"]

        env_content = (tmp_path / ".env").read_text()
        assert f"{CASE_API_KEY_ENV_VAR}=enc-123" in env_content

        # Runtime settings should also be updated (without requiring a restart)
        assert service.settings.elasticsearch_case_api_key == "enc-123"

    async def test_invalidates_stale_same_name_keys(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        # active_only=True filters invalidated keys server-side, so the listing
        # only ever contains still-active keys.
        listing = {"api_keys": [{"id": "old-1"}]}
        service.client.security.get_api_key = AsyncMock(return_value=listing)

        await service.ensure_case_api_key()

        service.client.security.get_api_key.assert_called_once_with(
            name=CASE_API_KEY_NAME,
            active_only=True,
        )
        service.client.security.invalidate_api_key.assert_called_once_with(ids=["old-1"])
        service.client.security.create_api_key.assert_called_once()

    async def test_cleanup_failure_does_not_block_creation(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        service.client.security.get_api_key = AsyncMock(side_effect=RuntimeError("boom"))

        result = await service.ensure_case_api_key()

        assert result == "enc-123"
        service.client.security.create_api_key.assert_called_once()

    async def test_create_failure_raises_and_env_untouched(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        service.client.security.create_api_key = AsyncMock(side_effect=RuntimeError("denied"))

        with pytest.raises(RuntimeError, match="denied"):
            await service.ensure_case_api_key()

        assert not (tmp_path / ".env").exists()


class TestPersistEnvVar:
    def test_replaces_existing_line_without_duplicates(self, tmp_path):
        env = tmp_path / ".env"
        env.write_text(f"{CASE_API_KEY_ENV_VAR}=old\nOTHER=keep\n")

        _persist_env_var(env, CASE_API_KEY_ENV_VAR, "new-value")

        content = env.read_text()
        assert content.count(CASE_API_KEY_ENV_VAR) == 1
        assert f"{CASE_API_KEY_ENV_VAR}=new-value" in content
        assert "OTHER=keep" in content

    def test_appends_when_var_missing(self, tmp_path):
        env = tmp_path / ".env"
        env.write_text("OTHER=keep")  # Deliberately missing the trailing newline

        _persist_env_var(env, CASE_API_KEY_ENV_VAR, "v1")

        lines = env.read_text().splitlines()
        assert lines == ["OTHER=keep", f"{CASE_API_KEY_ENV_VAR}=v1"]

    def test_creates_file_when_missing(self, tmp_path):
        _persist_env_var(tmp_path / ".env", CASE_API_KEY_ENV_VAR, "v1")
        assert (tmp_path / ".env").read_text() == f"{CASE_API_KEY_ENV_VAR}=v1\n"
