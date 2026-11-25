import asyncio
import os

from dotenv import load_dotenv
from elasticsearch import AsyncElasticsearch

# .env dosyasını yükle
load_dotenv()


async def main():
    host = os.getenv("ELASTICSEARCH_HOST", "http://localhost:9200")
    api_key = os.getenv("ELASTICSEARCH_API_KEY")

    if api_key:
        print(f"Connecting to {host} using API key...")
        client = AsyncElasticsearch(hosts=[host], api_key=api_key, verify_certs=False)
    else:
        user = os.getenv("ELASTICSEARCH_USERNAME", "elastic")
        password = os.getenv("ELASTICSEARCH_PASSWORD", "changeme")
        print(f"Connecting to {host} as {user}...")
        client = AsyncElasticsearch(hosts=[host], basic_auth=(user, password), verify_certs=False)

    try:
        info = await client.info()
        print(f"✅ Authentication Successful! Version: {info['version']['number']}")
    except Exception as e:  # noqa: BLE001
        print(f"❌ Connection Failed: {e}")
    finally:
        await client.close()


asyncio.run(main())
