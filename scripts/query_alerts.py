"""Dev/debug CLI'ı: search_alerts/get_alert_by_id'yi elle test etmek için.
Kullanım:
    uv run python scripts/query_alerts.py get <alert_id>
    uv run python scripts/query_alerts.py search --since now-3h --severity high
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
    else:
        result = await provider.search_alerts(
            kql_query=args.kql,
            severity=args.severity,
            status=args.status,
            time_range_start=args.since,
            time_range_end=args.until,
            page=args.page,
            page_size=args.page_size,
        )

    print(json.dumps(result, indent=2, default=str, ensure_ascii=False))
    await es.close()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Elasticsearch alert sorgulama CLI'ı (dev/debug amaçlı)")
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

    return parser.parse_args()


if __name__ == "__main__":
    asyncio.run(run(parse_args()))
