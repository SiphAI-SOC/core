"""Dev/debug CLI'ı: schema.py kodunu elle test etmek için.
Kullanım:
    uv run python scripts/test_alert_schema.py 
Not: severity belirtmek bazen hataya sebep oluyor, bu durumda kaldırılıp denenebilir. 
"""


import asyncio
from src.core.models.schemas import Alert, AlertListResponse
from src.core.interfaces.alert_provider import ElasticsearchAlertProvider
from src.integrations.elasticsearch.service import ElasticsearchService
from src.core.config.settings import get_settings

async def main():
    settings = get_settings()
    es_service = ElasticsearchService(settings)
    await es_service.connect()
    
    provider = ElasticsearchAlertProvider(es_service)
    
    # Alert'leri çek
    result = await provider.search_alerts(
        kql_query="",
        time_range_start="now-1h"
    )
    
    print(f"Found {result['total']} alerts")
    
    # AlertListResponse modelini dene
    try:
        alert_response = AlertListResponse(**result)
        print(f"✅ AlertListResponse validated!")
        print(f"   Total: {alert_response.total}")
        print(f"   Page: {alert_response.page}")
        print(f"   First alert: {alert_response.alerts[0].rule_name if alert_response.alerts else 'None'}")
        
        # İlk alert'in detaylarını yazdır
        if alert_response.alerts:
            first = alert_response.alerts[0]
            print(f"   Severity: {first.severity}")
            print(f"   Status: {first.status}")
            print(f"   Source IP: {first.source_ip}")
            print(f"   Rule Name: {first.rule_name}")
            
    except Exception as e:
        print(f"❌ Validation error: {e}")
    
    await es_service.close()

asyncio.run(main())