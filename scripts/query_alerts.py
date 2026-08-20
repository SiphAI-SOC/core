"""Dev/debug CLI'ı: AlertProvider metodlarını elle test etmek için.
Kullanım:
    uv run python scripts/query_alerts.py get <alert_id>
    uv run python scripts/query_alerts.py search --since now-3h --severity high
    uv run python scripts/query_alerts.py get-fields <alert_id>
    uv run python scripts/query_alerts.py update-status <alert_id> resolved [--comment "..."]
    uv run python scripts/query_alerts.py add-tags <alert_id> tag1 tag2
"""

import argparse
import asyncio
import json

from src.core.config.settings import get_settings
from src.core.interfaces.alert_provider import ElasticsearchAlertProvider
from src.integrations.elasticsearch.service import ElasticsearchService


async def run(args: argparse.Namespace) -> None:
    es = ElasticsearchService(get_settings())
    await es.connect()
    provider = ElasticsearchAlertProvider(es)

    if args.command == "get":
        result = await provider.get_alert_by_id(args.alert_id)
    elif args.command == "search":
        result = await provider.search_alerts(
            kql_query=args.kql,
            severity=args.severity,
            status=args.status,
            time_range_start=args.since,
            time_range_end=args.until,
            page=args.page,
            page_size=args.page_size,
        )
    elif args.command == "get-fields":
        result = await provider.get_alert_fields(args.alert_id)
    elif args.command == "update-status":
        ok = await provider.update_alert_status(
            alert_id=args.alert_id,
            status=args.status,
            comment=args.comment,
        )
        result = {"success": ok}
    elif args.command == "add-tags":
        ok = await provider.add_alert_tags(
            alert_id=args.alert_id,
            tags=args.tags,
        )
        result = {"success": ok}
    else:
        result = {"error": f"unknown command: {args.command}"}

    print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
    await es.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Elasticsearch alert CLI (dev/debug amaçlı)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    get_parser = subparsers.add_parser("get", help="Tek alert'i id ile getir")
    get_parser.add_argument("alert_id")

    search_parser = subparsers.add_parser("search", help="Filtrelerle alert ara")
    search_parser.add_argument("--kql", default=None, help="Serbest metin KQL sorgusu")
    search_parser.add_argument("--severity", default=None)
    search_parser.add_argument("--status", default=None)
    search_parser.add_argument("--since", default=None, help="Örn. now-3h, now-24h, ISO tarih")
    search_parser.add_argument("--until", default=None)
    search_parser.add_argument("--page", type=int, default=1)
    search_parser.add_argument("--page-size", type=int, default=50, dest="page_size")

    fields_parser = subparsers.add_parser("get-fields", help="Alert'in yapılandırılmış field'larını getir")
    fields_parser.add_argument("alert_id")

    status_parser = subparsers.add_parser("update-status", help="Alert durumunu güncelle")
    status_parser.add_argument("alert_id")
    status_parser.add_argument("status", choices=["new", "in_progress", "resolved", "false_positive"])
    status_parser.add_argument("--comment", default=None, help="İsteğe bağlı yorum")

    tags_parser = subparsers.add_parser("add-tags", help="Alert'e etiket ekle (duplicate kontrolü ile)")
    tags_parser.add_argument("alert_id")
    tags_parser.add_argument("tags", nargs="+", help="Eklenecek etiketler (boşlukla ayır)")

    return parser.parse_args()


if __name__ == "__main__":
    asyncio.run(run(parse_args()))
