"""Alert schema validation test with real ES data."""

import asyncio

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.models.schemas import Alert
from siphai_core.integrations.elasticsearch.service import ElasticsearchService


async def test_alert_schema():
    es = ElasticsearchService(get_settings())
    await es.connect()
    provider = ElasticsearchAlertProvider(es)

    result = await provider.search_alerts(
        time_range_start="now-24h",
        page_size=5,
    )

    alerts = result.get("alerts", [])
    print(f"Found {len(alerts)} alerts")
    print(f"Total: {result.get('total')}")
    print()

    # Get first alert raw
    if alerts:
        raw_alert = alerts[0]
        print("=== RAW ALERT KEYS ===")
        print(list(raw_alert.keys())[:20])
        print()

        # Test Alert model with by_alias=True
        print("=== Alert.from_alert with by_alias=True ===")
        try:
            alert = Alert(**raw_alert)
            print("✅ Alert created successfully")
            print(f"   id: {alert.id}")
            print(f"   title: {alert.title}")
            print(f"   severity: {alert.severity}")
            print(f"   lifecycle_status: {alert.lifecycle_status}")
            print(f"   workflow_status: {alert.workflow_status}")
            print(f"   source_ip: {alert.source_ip}")
            print(f"   dest_ip: {alert.dest_ip}")
            print(f"   rule_name: {alert.rule_name}")
            print(f"   host_name: {alert.host_name}")
            print(f"   rule_uuid: {alert.rule_uuid}")
            print(f"   risk_score: {alert.risk_score}")
            print(f"   start: {alert.start}")
            print(f"   last_detected: {alert.last_detected}")
            print(f"   case_ids: {alert.case_ids}")
            print(f"   attack_ids: {alert.attack_ids}")
            print(f"   attack_tactic: {alert.attack_tactic}")
            print(f"   workflow_tags: {alert.workflow_tags}")
            print(f"   workflow_reason: {alert.workflow_reason}")
            print(f"   muted: {alert.muted}")
            print(f"   is_interim: {alert.is_interim}")
            print(f"   url: {alert.url}")
        except Exception as e:  # noqa: BLE001
            print(f"❌ Error: {e}")
            import traceback
            traceback.print_exc()

    await es.close()


if __name__ == "__main__":
    asyncio.run(test_alert_schema())
