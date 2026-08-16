import asyncio
from elasticsearch import AsyncElasticsearch
import os
from dotenv import load_dotenv

# .env dosyasını yükle
load_dotenv()

async def main():
    host = os.getenv("ELASTICSEARCH_HOST", "http://localhost:9200")
    user = os.getenv("ELASTICSEARCH_USERNAME", "elastic")
    password = os.getenv("ELASTICSEARCH_PASSWORD", "changeme")
    
    print(f"Connecting to {host} as {user}...")
    
    client = AsyncElasticsearch(
        hosts=[host],
        basic_auth=(user, password),
        verify_certs=False
    )
    
    try:
        info = await client.info()
        print(f"✅ Authentication Successful! Version: {info['version']['number']}")
    except Exception as e:
        print(f"❌ Connection Failed: {e}")
    finally:
        await client.close()

asyncio.run(main())
