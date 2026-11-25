from unittest.mock import MagicMock

import pytest

from siphai_core.integrations.elasticsearch.service import ElasticsearchService


@pytest.fixture
def service() -> ElasticsearchService:
    svc = ElasticsearchService(settings=MagicMock())
    svc.settings.elasticsearch_case_username = None
    svc.settings.elasticsearch_case_password = None
    svc.client = MagicMock()
    return svc


class TestCaseClient:
    """case_client property: named user yaklaşımı (restricted index yazımı)."""

    def test_returns_main_client_when_no_case_credentials(self, service):
        """Credentials tanımlı değilse ana client'a dönmeli."""
        result = service.case_client
        assert result is service.client

    def test_returns_separate_client_with_case_credentials(self, service):
        """Credentials tanımlıysa ayrı basic-auth client dönmeli."""
        service.settings.elasticsearch_case_username = "siphai-case-writer"
        service.settings.elasticsearch_case_password = "test-pass"
        
        mock_client = MagicMock()
        service._build_client = MagicMock(return_value=mock_client)
        
        result = service.case_client
        
        assert result is mock_client
        service._build_client.assert_called_once_with(
            basic_auth=("siphai-case-writer", "test-pass")
        )

    def test_returns_main_client_when_only_username_set(self, service):
        """Sadece username tanımlıysa (password eksik) ana client'a dönmeli."""
        service.settings.elasticsearch_case_username = "siphai-case-writer"
        service.settings.elasticsearch_case_password = None
        
        result = service.case_client
        assert result is service.client

    def test_returns_main_client_when_only_password_set(self, service):
        """Sadece password tanımlıysa (username eksik) ana client'a dönmeli."""
        service.settings.elasticsearch_case_username = None
        service.settings.elasticsearch_case_password = "test-pass"
        
        result = service.case_client
        assert result is service.client

    def test_returns_main_client_when_empty_strings(self, service):
        """Boş string değerler tanımsız sayılmalı."""
        service.settings.elasticsearch_case_username = ""
        service.settings.elasticsearch_case_password = ""
        
        result = service.case_client
        assert result is service.client
