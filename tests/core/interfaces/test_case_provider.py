import uuid
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock

import pytest

from siphai_core.core.interfaces.case_provider import CASE_INDEX, ElasticsearchCaseProvider


def make_search_response(hits: list[dict], total: int) -> dict:
    return {"hits": {"hits": hits, "total": {"value": total}}}


def not_found_error() -> Exception:
    from elasticsearch.exceptions import NotFoundError

    return NotFoundError("document missing", None, {})


def conflict_error() -> Exception:
    from elasticsearch import ConflictError

    return ConflictError("version conflict", None, {})


@pytest.fixture
def es_service():
    service = MagicMock()
    service.client = MagicMock()
    service.client.index = AsyncMock(return_value={"_id": "case-1"})
    service.client.get = AsyncMock()
    service.client.update = AsyncMock()
    service.client.search = AsyncMock()

    # Named user yaklaşımı: case_credentials tanımlı değilse ana client'a dön
    service.settings.elasticsearch_case_username = None
    service.settings.elasticsearch_case_password = None
    service.settings.elasticsearch_username = "test-user"
    service.settings.elasticsearch_profile_uid = ""
    service.settings.elasticsearch_case_index = None

    # case_client property'si: credentials yoksa ana client'ı döndürsün
    service.case_client = service.client
    return service


@pytest.fixture
def provider(es_service):
    return ElasticsearchCaseProvider(es_service)


class TestCreateCase:
    async def test_document_shape_and_returned_id(self, provider, es_service):
        result = await provider.create_case(
            title="Şüpheli SSH girişi", description="brute force", severity=2, author="senanur"
        )

        assert result["id"] == "case-1"
        _, kwargs = es_service.client.index.call_args
        assert kwargs["index"] == CASE_INDEX
        # Hemen ardından gelen list/get gibi aramaların dokümanı görebilmesi
        # için yazım bir sonraki refresh'e kadar bekletilmeli (near-real-time yarışı).
        assert kwargs["refresh"] == "wait_for"
        doc = kwargs["document"]
        assert doc["type"] == "cases"
        assert doc["namespaces"] == ["default"]
        assert doc["managed"] is False
        assert doc["cases"]["title"] == "Şüpheli SSH girişi"
        assert doc["cases"]["severity"] == 2
        assert doc["cases"]["status"] == 0  # open ile başlar
        assert doc["cases"]["owner"] == "securitySolution"
        assert doc["cases"]["settings"] == {
            "syncAlerts": True,
            "extractObservables": False,
        }
        # created_at parse edilebilir ISO zaman damgası olmalı
        datetime.fromisoformat(doc["cases"]["created_at"])

    async def test_alert_ids_become_references(self, provider, es_service):
        await provider.create_case(title="t", description="d", severity=1, alert_ids=["a1", "a2"], author="senanur")

        _, kwargs = es_service.client.index.call_args
        assert kwargs["document"]["references"] == [
            {"id": "a1", "type": "alert", "name": ""},
            {"id": "a2", "type": "alert", "name": ""},
        ]

    async def test_no_alerts_yields_empty_references(self, provider, es_service):
        await provider.create_case(title="t", description="d", severity=1, author="senanur")

        _, kwargs = es_service.client.index.call_args
        assert kwargs["document"]["references"] == []

    async def test_missing_author_raises_value_error(self, provider, es_service):
        # Contract: attribution must be explicit — silent fallback is not allowed.
        with pytest.raises(ValueError, match="explicit 'author'"):
            await provider.create_case(title="t", description="d", severity=1)

        es_service.client.index.assert_not_called()

    async def test_explicit_author_and_profile_uid(self, provider, es_service):
        es_service.settings.elasticsearch_profile_uid = "p-9"

        await provider.create_case(title="t", description="d", severity=1, author="elif")

        _, kwargs = es_service.client.index.call_args
        assert kwargs["document"]["cases"]["created_by"] == {
            "username": "elif",
            "profile_uid": "p-9",
        }


class TestGetCase:
    async def test_found_returns_source_merged_with_id(self, provider, es_service):
        source = {"type": "cases", "cases": {"title": "x"}}
        es_service.client.get.return_value = {"_id": "c-1", "_source": source}

        assert await provider.get_case("c-1") == {"id": "c-1", **source}
        es_service.client.get.assert_awaited_once_with(index=CASE_INDEX, id="c-1")

    async def test_not_found_returns_none(self, provider, es_service):
        es_service.client.get.side_effect = not_found_error()

        assert await provider.get_case("missing") is None


class TestUpdateCaseStatus:
    async def test_updates_status_and_sets_updated_at(self, provider, es_service):
        source = {"type": "cases", "cases": {"status": 0}}
        es_service.client.get.return_value = {"_source": source, "_seq_no": 5, "_primary_term": 1}
        result = await provider.update_case_status("c-1", status=20)

        assert result is True
        _, kwargs = es_service.client.update.call_args
        assert kwargs["index"] == CASE_INDEX
        assert kwargs["id"] == "c-1"
        # Statü değişikliği filtreli listelemelerde anında görünsün.
        assert kwargs["refresh"] == "wait_for"
        assert kwargs["doc"]["cases"]["status"] == 20
        datetime.fromisoformat(kwargs["doc"]["cases"]["updated_at"])

    async def test_first_transition_to_in_progress_stamps_time(self, provider, es_service):
        source = {"type": "cases", "cases": {"status": 0}}  # in_progress_at henüz yok
        es_service.client.get.return_value = {"_source": source, "_seq_no": 5, "_primary_term": 1}
        await provider.update_case_status("c-1", status=10)

        _, kwargs = es_service.client.update.call_args
        cases_doc = kwargs["doc"]["cases"]
        assert cases_doc["status"] == 10
        datetime.fromisoformat(cases_doc["in_progress_at"])  # ilk geçiş: damga vuruldu

    async def test_return_to_in_progress_keeps_original_timestamp(self, provider, es_service):
        original = "2026-08-01T09:00:00+00:00"
        # Kapalı case yeniden açılıp tekrar in-progress'a alınıyor:
        # write-once semantiği yüzünden ORİJİNAL damga korunmalı.
        source = {"type": "cases", "cases": {"status": 20, "in_progress_at": original}}
        es_service.client.get.return_value = {"_source": source, "_seq_no": 5, "_primary_term": 1}

        await provider.update_case_status("c-1", status=10)

        _, kwargs = es_service.client.update.call_args
        # write-once: original in_progress_at korunmalı → partial doc onu İÇERMEZ
        assert "in_progress_at" not in kwargs["doc"]["cases"]
        assert kwargs["doc"]["cases"]["status"] == 10

    async def test_other_statuses_never_write_in_progress_at(self, provider, es_service):
        source = {"type": "cases", "cases": {"status": 10}}
        es_service.client.get.return_value = {"_source": source, "_seq_no": 5, "_primary_term": 1}

        await provider.update_case_status("c-1", status=20)  # kapatma

        _, kwargs = es_service.client.update.call_args
        assert "in_progress_at" not in kwargs["doc"]["cases"]

    async def test_missing_case_returns_false_without_update(self, provider, es_service):
        es_service.client.get.side_effect = not_found_error()

        result = await provider.update_case_status("ghost", status=10)

        assert result is False
        es_service.client.update.assert_not_called()

    async def test_invalid_status_raises_before_any_read(self, provider, es_service):
        with pytest.raises(ValueError, match="invalid case status"):
            await provider.update_case_status("c-1", status=999)
        es_service.client.get.assert_not_called()
        es_service.client.update.assert_not_called()


class TestAddComment:
    async def test_writes_attachment_and_increments_counter(self, provider, es_service):
        es_service.client.get.return_value = {
            "_id": "c-1",
            "_source": {"type": "cases", "cases": {"title": "x"}},
            "_seq_no": 7,
            "_primary_term": 2,
        }

        result = await provider.add_comment("c-1", "analiz eklendi", author="senanur")

        assert result is True

        # 1. çağrı: attachment dokümanı
        _, index_kwargs = es_service.client.index.call_args
        assert index_kwargs["index"] == ".cases-attachments"
        doc = index_kwargs["document"]
        assert doc["case"] == {"id": "c-1"}
        assert doc["attachment"]["comment"] == "analiz eklendi"
        assert doc["attachment"]["type"] == "comment"
        uuid.UUID(doc["attachment"]["attachment_id"])  # deterministic id (valid hex → UUID-format)
        assert doc["created_by"] == {"username": "senanur"}
        assert doc["space_id"] == "default"
        assert index_kwargs["refresh"] == "wait_for"  # yorum yazdı-yanıt-döndü anında okunur

        # 2. çağrı: total_comments Python'da artırıldı, sürüm korumasıyla yazıldı
        # (proje kuralı: Painless yasak → OCC'li oku-artır-yaz)
        _, update_kwargs = es_service.client.update.call_args
        assert update_kwargs["index"] == CASE_INDEX
        assert update_kwargs["id"] == "c-1"
        assert update_kwargs["refresh"] == "wait_for"
        assert update_kwargs["doc"] == {"cases": {"total_comments": 1}}
        assert update_kwargs["if_seq_no"] == 7
        assert update_kwargs["if_primary_term"] == 2

    async def test_missing_counter_field_starts_from_zero(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"type": "cases", "cases": {}},  # total_comments hiç yoktu
            "_seq_no": 3,
            "_primary_term": 1,
        }

        assert await provider.add_comment("c-1", "ilk yorum", author="a") is True

        _, kwargs = es_service.client.update.call_args
        assert kwargs["doc"] == {"cases": {"total_comments": 1}}

    async def test_conflict_retries_with_refreshed_version(self, provider, es_service):
        # İlk denemede araya eşzamanlı yazım girdi (409); ikinci deneme
        # TAZE sürümü okuyup onunla yazmalı — ezberlenen eski değille değil.
        es_service.client.get.side_effect = [
            {"_source": {"cases": {"total_comments": 4}}, "_seq_no": 10, "_primary_term": 1},
            {"_source": {"cases": {"total_comments": 5}}, "_seq_no": 11, "_primary_term": 1},
        ]
        es_service.client.update.side_effect = [conflict_error(), {}]

        assert await provider.add_comment("c-1", "iki", author="a") is True

        first_call, second_call = es_service.client.update.call_args_list
        assert first_call.kwargs["if_seq_no"] == 10
        assert first_call.kwargs["doc"] == {"cases": {"total_comments": 5}}
        assert second_call.kwargs["if_seq_no"] == 11  # taze versiyon
        assert second_call.kwargs["doc"] == {"cases": {"total_comments": 6}}

    async def test_persistent_conflict_raises_after_max_attempts(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"cases": {"total_comments": 1}},
            "_seq_no": 1,
            "_primary_term": 1,
        }
        es_service.client.update.side_effect = conflict_error()

        with pytest.raises(RuntimeError, match="attempts"):
            await provider.add_comment("c-1", "yorum", author="a")

        assert es_service.client.update.await_count == ElasticsearchCaseProvider.MAX_COUNTER_ATTEMPTS

    async def test_missing_author_raises_and_writes_nothing(self, provider, es_service):
        # create_case ile aynı sözleşme: sessiz atıf yok.
        with pytest.raises(ValueError, match="explicit 'author'"):
            await provider.add_comment("c-1", "yorum", author="")

        es_service.client.index.assert_not_called()
        es_service.client.update.assert_not_called()

    async def test_attachment_ids_are_unique_per_call(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"type": "cases", "cases": {"total_comments": 0}},
            "_seq_no": 1,
            "_primary_term": 1,
        }
        await provider.add_comment("c-1", "bir", author="a")
        first = es_attachment_id(provider)
        await provider.add_comment("c-1", "iki", author="a")
        second = es_attachment_id(provider)
        assert first != second

    async def test_retry_uses_same_attachment_id(self, provider, es_service):
        # Same logical comment (case+comment+author) -> deterministic id, so a
        # caller-retry overwrites instead of creating a duplicate attachment.
        es_service.client.get.return_value = {
            "_source": {"type": "cases", "cases": {"total_comments": 0}},
            "_seq_no": 1,
            "_primary_term": 1,
        }
        await provider.add_comment("c-1", "aynı", author="a")
        first = es_attachment_id(provider)
        await provider.add_comment("c-1", "aynı", author="a")
        second = es_attachment_id(provider)
        assert first == second


def es_attachment_id(provider: ElasticsearchCaseProvider) -> str:
    _, kwargs = provider.es.client.index.call_args
    return kwargs["document"]["attachment"]["attachment_id"]


class TestListCases:
    async def test_always_filters_type_cases_and_sorts_desc(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.list_cases()

        _, kwargs = es_service.client.search.call_args
        assert kwargs["query"] == {"bool": {"filter": [{"term": {"type": "cases"}}]}}
        assert kwargs["sort"] == [{"cases.created_at": {"order": "desc"}}]

    async def test_status_and_severity_terms_added_when_given(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.list_cases(status=10, severity=2)

        _, kwargs = es_service.client.search.call_args
        filters = kwargs["query"]["bool"]["filter"]
        assert {"term": {"cases.status": 10}} in filters
        assert {"term": {"cases.severity": 2}} in filters

    async def test_pagination_computes_from_offset(self, provider, es_service):
        es_service.client.search.return_value = make_search_response([], 0)

        await provider.list_cases(page=3, page_size=5)

        _, kwargs = es_service.client.search.call_args
        assert kwargs["from_"] == 10
        assert kwargs["size"] == 5

    async def test_hits_flattened_with_id_and_total(self, provider, es_service):
        hits = [
            {"_id": "c-1", "_source": {"cases": {"title": "bir"}}},
            {"_id": "c-2", "_source": {"cases": {"title": "iki"}}},
        ]
        es_service.client.search.return_value = make_search_response(hits, 2)

        result = await provider.list_cases()

        assert result["total"] == 2
        assert result["page_size"] == 20
        assert result["cases"][0] == {"_id": "c-1", "cases": {"title": "bir"}}


class TestClientProperty:
    async def test_falls_back_to_main_client_without_case_credentials(self, provider, es_service):
        # Credentials tanımlı değilse ana client'a dönmeli
        assert provider.client is es_service.client

    async def test_uses_separate_client_with_case_credentials(self, es_service):
        sentinel_client = MagicMock()
        es_service.settings.elasticsearch_case_username = "siphai-case-writer"
        es_service.settings.elasticsearch_case_password = "test-pass"
        es_service.case_client = sentinel_client
        provider = ElasticsearchCaseProvider(es_service)

        assert provider.client is sentinel_client

    async def test_close_is_noop(self, provider, es_service):
        # Named user yaklaşımında close() noop olmalı (ayrı client kapattığımız yok)
        await provider.close()
        es_service.client.close.assert_not_called()

    async def test_close_without_client_access_is_a_safe_noop(self, provider, es_service):
        await provider.close()  # hiç ayrı client kurulmadan kapanış
        es_service.client.close.assert_not_called()  # ana cliente asla dokunulmaz

    async def test_conflict_retries_then_succeeds(self, provider, es_service):
        es_service.client.get.return_value = {"_source": {"cases": {"status": 0}}, "_seq_no": 5, "_primary_term": 1}
        es_service.client.update = AsyncMock(side_effect=[conflict_error(), {"result": "updated"}])
        result = await provider.update_case_status("c-1", status=10)
        assert result is True
        assert es_service.client.update.await_count == 2

    async def test_persistent_conflict_raises(self, provider, es_service):
        es_service.client.get.return_value = {"_source": {"cases": {"status": 0}}, "_seq_no": 5, "_primary_term": 1}
        es_service.client.update = AsyncMock(side_effect=conflict_error())
        with pytest.raises(RuntimeError):
            await provider.update_case_status("c-1", status=10)
        assert es_service.client.update.await_count == ElasticsearchCaseProvider.MAX_COUNTER_ATTEMPTS


class TestResolveCaseIndex:
    async def test_uses_configured_setting(self, provider, es_service):
        es_service.settings.elasticsearch_case_index = ".kibana_alerting_cases_custom"
        assert await provider._resolve_case_index() == ".kibana_alerting_cases_custom"

    async def test_discovers_via_get_alias(self, provider, es_service):
        es_service.client.indices.get_alias = AsyncMock(
            return_value={".kibana_alerting_cases_9.5.0_001": {}, ".kibana_alerting_cases_9.6.0_001": {}}
        )
        assert await provider._resolve_case_index() == ".kibana_alerting_cases_9.6.0_001"
        # Cached on subsequent calls
        es_service.client.indices.get_alias.reset_mock()
        assert await provider._resolve_case_index() == ".kibana_alerting_cases_9.6.0_001"
        es_service.client.indices.get_alias.assert_not_called()

    async def test_discovers_via_indices_get_fallback(self, provider, es_service):
        es_service.client.indices.get_alias = AsyncMock(side_effect=RuntimeError("no alias"))
        es_service.client.indices.get = AsyncMock(return_value={".kibana_alerting_cases_9.6.0_001": {}})
        assert await provider._resolve_case_index() == ".kibana_alerting_cases_9.6.0_001"

    async def test_falls_back_to_default_case_index(self, provider, es_service):
        es_service.client.indices.get_alias = AsyncMock(return_value={})
        es_service.client.indices.get = AsyncMock(return_value={})
        assert await provider._resolve_case_index() == CASE_INDEX


class TestLinkAlertsToCase:
    async def test_empty_alert_ids_is_noop(self, provider, es_service):
        assert await provider.link_alerts_to_case("c-1", []) is True
        es_service.client.get.assert_not_called()

    async def test_appends_deduped_alert_references(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"references": [{"id": "a1", "type": "alert", "name": ""}]},
            "_seq_no": 4,
            "_primary_term": 2,
        }
        assert await provider.link_alerts_to_case("c-1", ["a1", "a2", "a2", "a3"]) is True
        _, kwargs = es_service.client.update.call_args
        assert kwargs["doc"]["references"] == [
            {"id": "a1", "type": "alert", "name": ""},
            {"id": "a2", "type": "alert", "name": ""},
            {"id": "a3", "type": "alert", "name": ""},
        ]
        assert kwargs["if_seq_no"] == 4
        assert kwargs["if_primary_term"] == 2
        assert kwargs["refresh"] == "wait_for"

    async def test_all_duplicates_is_noop(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"references": [{"id": "a1", "type": "alert", "name": ""}]},
            "_seq_no": 4,
            "_primary_term": 2,
        }
        assert await provider.link_alerts_to_case("c-1", ["a1"]) is True
        es_service.client.update.assert_not_called()

    async def test_missing_case_returns_false(self, provider, es_service):
        es_service.client.get.side_effect = not_found_error()
        assert await provider.link_alerts_to_case("missing", ["a1"]) is False

    async def test_conflict_retries_then_succeeds(self, provider, es_service):
        es_service.client.get.side_effect = [
            {"_source": {"references": []}, "_seq_no": 1, "_primary_term": 1},
            {"_source": {"references": [{"id": "a0", "type": "alert", "name": ""}]}, "_seq_no": 2, "_primary_term": 1},
        ]
        es_service.client.update.side_effect = [conflict_error(), {}]
        assert await provider.link_alerts_to_case("c-1", ["a1"]) is True
        assert es_service.client.update.await_count == 2


class TestUpdateCase:
    async def test_noop_when_all_fields_none(self, provider, es_service):
        assert await provider.update_case("c-1") is True
        es_service.client.get.assert_not_called()

    async def test_invalid_status_raises(self, provider, es_service):
        with pytest.raises(ValueError, match="invalid case status"):
            await provider.update_case("c-1", status=999)

    async def test_updates_tags_verdict_and_status(self, provider, es_service):
        es_service.client.get.return_value = {
            "_source": {"cases": {"status": 0}},
            "_seq_no": 7,
            "_primary_term": 3,
        }
        assert await provider.update_case("c-1", status=10, tags=["t1", "t2"], verdict="true_positive") is True
        _, kwargs = es_service.client.update.call_args
        cases_doc = kwargs["doc"]["cases"]
        assert cases_doc["status"] == 10
        assert cases_doc["tags"] == ["t1", "t2"]
        assert cases_doc["verdict"] == "true_positive"
        datetime.fromisoformat(cases_doc["in_progress_at"])
        datetime.fromisoformat(cases_doc["updated_at"])
        assert kwargs["if_seq_no"] == 7
        assert kwargs["if_primary_term"] == 3


class TestListComments:
    async def test_queries_cases_attachments_chronologically(self, provider, es_service):
        hits = [
            {"_id": "att-1", "_source": {"attachment": {"comment": "first", "type": "comment"}}},
            {"_id": "att-2", "_source": {"attachment": {"comment": "second", "type": "comment"}}},
        ]
        es_service.client.search.return_value = make_search_response(hits, 2)

        comments = await provider.list_comments("c-1", page=2, page_size=10)

        assert len(comments) == 2
        assert comments[0]["_id"] == "att-1"
        _, kwargs = es_service.client.search.call_args
        assert kwargs["index"] == ".cases-attachments"
        assert kwargs["from_"] == 10
        assert kwargs["size"] == 10
        assert kwargs["sort"] == [{"created_at": {"order": "asc"}}]
        filters = kwargs["query"]["bool"]["filter"]
        assert {"term": {"case.id": "c-1"}} in filters
        assert {"term": {"attachment.type": "comment"}} in filters
