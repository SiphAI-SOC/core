"""Dev/debug CLI: to manually test the schema.py code.

Usage:
    Uv run python scripts/test_alert_schema.py
Note: Specifying severity sometimes causes an error, in this case it can be removed.

"""
"""Alert schema validation test with real ES data."""

import asyncio
from src.core.config.settings import get_settings
from src.core.interfaces.alert_provider import ElasticsearchAlertProvider
from src.integrations.elasticsearch.service import ElasticsearchService
from src.core.models.schemas import Alert, AlertListResponse


async def test_alert_schema():
    es = ElasticsearchService(get_settings())
    await es.connect()
    provider = ElasticsearchAlertProvider(es)

    result = await provider.search_alerts(
        time_range_start="now-24h",
        page_size=3,
    )

    alerts = result.get("alerts", [])
    print(f"Found {len(alerts)} alerts")
    print(f"Total: {result.get('total')}")
    print()

    # Test Alert model with ES data
    print("=== Alert Model Test ===")
    try:
        response = AlertListResponse(
            alerts=[Alert(**a) for a in alerts],
            total=result["total"],
            page=1,
            page_size=3
        )
        print("✅ AlertListResponse validated!")
        print()
        
        for i, alert in enumerate(response.alerts):
            print(f"--- Alert {i+1} ---")
            print(f"  id: {alert.id[:30]}...")
            print(f"  severity: {alert.severity}")
            print(f"  lifecycle_status: {alert.lifecycle_status}")
            print(f"  workflow_status: {alert.workflow_status}")
            print(f"  source_ip: {alert.source_ip}")
            print(f"  dest_ip: {alert.dest_ip}")
            print(f"  rule_name: {alert.rule_name}")
            print(f"  rule_category: {alert.rule_category}")
            print(f"  host_name: {alert.host_name}")
            print(f"  user_name: {alert.user_name}")
            print(f"  risk_score: {alert.risk_score}")
            print(f"  attack_tactic: {alert.attack_tactic}")
            print(f"  attack_technique: {alert.attack_technique}")
            print(f"  start: {alert.start}")
            print(f"  last_detected: {alert.last_detected}")
            print()
    except Exception as e:
        print(f"❌ Error: {e}")
        import traceback
        traceback.print_exc()

    await es.close()


if __name__ == "__main__":
    asyncio.run(test_alert_schema())
