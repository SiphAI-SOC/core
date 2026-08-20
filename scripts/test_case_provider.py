"""Case Provider CRUD test with real ES data."""

import asyncio

from src.core.config.settings import get_settings
from src.core.interfaces.case_provider import ElasticsearchCaseProvider
from src.integrations.elasticsearch.service import ElasticsearchService


async def test_case_provider():
    es = ElasticsearchService(get_settings())
    await es.connect()
    provider = ElasticsearchCaseProvider(es)

    # 1. Create case
    print("=== Create Case ===")
    created = await provider.create_case(
        title="test-case-from-provider",
        description="CRUD test için oluşturuldu.",
        severity=20,  # high
    )
    case_id = created["id"]
    print(f"✅ Created: {case_id}")
    print()

    # 2. Get case
    print("=== Get Case ===")
    fetched = await provider.get_case(case_id)
    if fetched:
        print(f"✅ Found: title={fetched['cases']['title']}, status={fetched['cases']['status']}")
    else:
        print("❌ Case not found")
    print()

    # 3. Update status -> in-progress
    print("=== Update Status (0 -> 10) ===")
    updated = await provider.update_case_status(case_id, status=10)
    print(f"✅ Updated: {updated}")
    fetched = await provider.get_case(case_id)
    print(f"  Status now: {fetched['cases']['status']}")
    print()

    # 4. Add comment
    print("=== Add Comment ===")
    commented = await provider.add_comment(case_id, comment="Bu bir test yorumu.", author="sena")
    print(f"✅ Comment added: {commented}")
    print()

    # 5. List cases
    print("=== List Cases ===")
    listing = await provider.list_cases(page=1, page_size=10)
    print(f"✅ Total cases: {listing['total']}")
    for c in listing["cases"]:
        cid = c["_id"]
        ctitle = c["cases"]["title"]
        cstatus = c["cases"]["status"]
        print(f"  - {cid} | {ctitle} | status={cstatus}")

    await es.close()


if __name__ == "__main__":
    asyncio.run(test_case_provider())