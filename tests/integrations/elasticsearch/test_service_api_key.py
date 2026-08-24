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
    # Default fixture = main session runs on BASIC auth (no main API key),
    # so bootstrap reuses the main client. API-key-mode tests override these.
    svc.settings.elasticsearch_case_api_key = None
    svc.settings.elasticsearch_api_key = None
    svc.settings.elasticsearch_username = None
    svc.settings.elasticsearch_password = None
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


def make_probe(active: bool = True) -> MagicMock:
    """Standalone client used by _is_case_key_active to probe key validity."""
    probe = MagicMock()
    probe.security.authenticate = AsyncMock(
        return_value={"username": "x"} if active else None
    )
    if not active:
        probe.security.authenticate.side_effect = RuntimeError("security_exception")
    probe.close = AsyncMock()
    return probe


def patch_probe(service: ElasticsearchService, probe: MagicMock) -> None:
    service._build_client = MagicMock(return_value=probe)


class TestEnsureCaseApiKey:
    async def test_valid_existing_key_returned_after_probe(self, service):
        service.settings.elasticsearch_case_api_key = "already-set"
        probe = make_probe(active=True)
        patch_probe(service, probe)

        result = await service.ensure_case_api_key()

        assert result == "already-set"
        probe.security.authenticate.assert_awaited_once()
        probe.close.assert_awaited_once()
        service.client.security.create_api_key.assert_not_called()
        service.client.security.get_api_key.assert_not_called()

    async def test_probe_is_built_with_the_stored_api_key(self, service):
        # Probe, saklanan değerin KENDİSİYLE kimliklenmelidir; yoksa geçerlilik
        # değil başka bir oturumun geçerliliği ölçülmüş olur.
        service.settings.elasticsearch_case_api_key = "already-set"
        probe = make_probe(active=True)
        patch_probe(service, probe)

        await service.ensure_case_api_key()

        service._build_client.assert_called_once_with(api_key="already-set")

    async def test_invalid_env_value_triggers_cleanup_and_recreation(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        service.settings.elasticsearch_case_api_key = "stale-env-value"
        patch_probe(service, make_probe(active=False))

        result = await service.ensure_case_api_key()

        assert result == "enc-123"
        service.client.security.create_api_key.assert_called_once()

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

    async def test_api_key_mode_bootstraps_via_basic_auth_client(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        # Main session runs on an API key → derived keys cannot carry role
        # descriptors, so cleanup + creation must go through a separate
        # basic-auth client built from user credentials.
        service.settings.elasticsearch_api_key = "main-key"
        service.settings.elasticsearch_username = "case-bot"
        service.settings.elasticsearch_password = "secret"

        probe = make_probe(active=False)
        bootstrap = MagicMock()
        bootstrap.security = MagicMock(spec=SecurityClient)
        bootstrap.security.get_api_key = AsyncMock(return_value={"api_keys": [{"id": "old-1"}]})
        bootstrap.security.invalidate_api_key = AsyncMock()
        bootstrap.security.create_api_key = AsyncMock(return_value={"encoded": "enc-123"})
        bootstrap.close = AsyncMock()

        def fake_build_client(api_key=None, basic_auth=None):
            return bootstrap if basic_auth is not None else probe

        service._build_client = MagicMock(side_effect=fake_build_client)

        result = await service.ensure_case_api_key()

        assert result == "enc-123"
        service._build_client.assert_any_call(basic_auth=("case-bot", "secret"))
        bootstrap.security.invalidate_api_key.assert_called_once_with(ids=["old-1"])
        bootstrap.security.create_api_key.assert_called_once()
        assert service.client.security.create_api_key.call_count == 0  # main client untouched
        bootstrap.close.assert_awaited_once()  # temporary client is closed

    async def test_api_key_session_without_user_credentials_raises(self, service, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        service.settings.elasticsearch_api_key = "main-key"
        # username/password remain None → bootstrap impossible

        with pytest.raises(RuntimeError, match="derived keys"):
            await service.ensure_case_api_key()

        assert not (tmp_path / ".env").exists()
        service.client.security.create_api_key.assert_not_called()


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
