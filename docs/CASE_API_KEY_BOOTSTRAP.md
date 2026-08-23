# Case API Key Bootstrap (`ensure_case_api_key`)

## Ne işe yarıyor

`src/integrations/elasticsearch/service.py` içindeki `ElasticsearchService.ensure_case_api_key()` — case işlemleri (create/comment/list) için kullanılan **ayrı ve en az yetkili** API key'in var olmasını garanti eder.

Neden ayrı key? Case yazmaları `.kibana` sistem index'lerine dokunur; ana bağlantı (superuser veya basic auth) bu kadar güçlü olmasın diye `CaseProvider`, varsa `ELASTICSEARCH_CASE_API_KEY` ile ayrı bir client kurar (bkz. `case_provider.py` içindeki `client` property). Bu fonksiyon o key'in "yoksa üretilmesini" otomatikleştirir.

## Mantık akışı (adım adım)

```
ensure_case_api_key() çağrıldı
│
├─ 1. settings'te ELASTICSEARCH_CASE_API_KEY dolu mu?
│     EVET → hiçbir şeye dokunma, mevcut değeri dön  ← idempotent davranış
│
└─ 2. HAYIR (bağlı client gerekir; connect()'ten sonra çağrılmalı):
     ├─ 2a. Aynı isimli (siphai-case-writer) hâlâ geçerli eski key'leri sorgula
     │       ve geçersiz kıl (invalidate). Yetim key birikmesin.
     │       Bu adım best-effort'tur: hata alırsa sadece uyarı loglar,
     │       üretimi engellemez.
     ├─ 2b. Yeni key ÜRET (ES Security API: client.security.create_api_key).
     │       Rol tanımı SADECE iki dizine erişim verir (aşağıda detay).
     ├─ 2c. Dönen encoded değeri .env'e yaz (_persist_env_var) ve
     │       runtime'daki settings nesnesini de güncelle → uygulama
     │       restart gerektirmeden yeni key'i kullanır.
     └─ 2d. Encoded değeri dön.
```

## Neden "eski key'i bulup yeniden kullanmak" yerine "geçersiz kıl + yeniden üret"?

API key'in `encoded` değeri (`id:secret` base64) **yalnızca üretim anında** bir kez döner; sonradan ES'ten geri okunamaz. Yani ismiyle eski key'i bulsak bile onun encoded değerine ulaşmamız imkânsız. Bu yüzden tek doğru strateji: eskiyi geçersiz kıl, yenisini üret, değerini kalıcı olarak `.env`'e yaz.

## En az yetki ilkesi (rol descriptor)

Üretilen key'in yetkileri **tam olarak** şu:

```python
role_descriptors = {
    "siphai-case-writer": {
        "cluster": [],                       # cluster düzeyinde hiçbir yetki yok
        "indices": [{
            "names": [".kibana_alerting_cases_*", ".cases-attachments"],
            "privileges": ["read", "write", "create_index"],
        }],
    }
}
```

Önemli ayrım: key'i **üreten** isteğin yapılabilmesi için ana bağlantının güvenlik yönetimi yetkisi olması gerekir (superuser/basic auth). Ancak **sonuçtaki key** bu yetkileri MİRAS ALMAZ — rol descriptor ne yazıyorsa sadece onu yapabilir. Süperuser anahtarıyla açılan kapıdan süperuser olmayan bir anahtar çıkar.

Wildcard (`_9.5.0_001` yerine `_*)`) bilinçli: Kibana versiyon atlarsa index adı değişecek, key geçerliliğini korusun.

## `_persist_env_var` helper'ı

`.env` yazımını güvenli yapan üç davranış:

1. Değişken zaten varsa satırı **yerinde değiştirir** (`^KEY=.*$` regex, ilk eşleşme) → duplicate satır oluşmaz
2. Yoksa dosya sonuna ekler (eksik trailing-newline'ı düzelterek) → mevcut diğer değişkenlere dokunmaz
3. Dosya hiç yoksa oluşturur

Değer **asla loglanmaz** — loglarda sadece işlem adı görünür.

## Kullanım örneği

```python
from src.core.config.settings import get_settings
from src.integrations.elasticsearch.service import ElasticsearchService

es = ElasticsearchService(get_settings())
await es.connect()

# Case provider kurulmadan ÖNCE garantiye al:
await es.ensure_case_api_key()
provider = ElasticsearchCaseProvider(es)   # client property artık case key'ini kullanır
```

Şu an fonksiyon hiçbir yerden otomatik çağrılmıyor — API lifespan'ında `connect()` sonrası çağrılması planlanıyor (çağıran tarafa bırakıldı, gizli yan etkisi olmasın diye).

## Gerekli env değişkenleri / ön koşullar

| Değişken | Rolü |
|----------|------|
| `ELASTICSEARCH_HOST` + auth | Bağlantı (ana kimlik; key üretimi için manage_security yetkisi gerekir) |
| `ELASTICSEARCH_CASE_API_KEY` | Boş/belirsizse üretilir, sonra buraya yazılır |

Not: `.env` yolu **çalışma dizinine göre** (`Path(".env")`) çözümlenir — README'deki gibi proje kökünden çalıştırın.

## Testler

`tests/integrations/elasticsearch/test_service_api_key.py` — 11 unit test (#27 konvansiyonu, `client.security` mock'lu, gerçek ES'e gitmez):

- `TestEnsureCaseApiKey` (5): mevcut key early-return (hiçbir security çağrısı yok), üretim + rol descriptor doğrulaması + `.env` yazımı + runtime settings güncellemesi, stale key invalidation (zaten invalidated'a dokunmama), cleanup hatasına rağmen üretimin devamı, üretim hatasında exception + `.env`'e dokunmama
- `TestPersistEnvVar` (3): satır değiştirme (duplicate'siz, komşu satırlar korunur), eksik newline ile append, dosya yoksa oluşturma

```bash
uv run pytest tests/integrations/elasticsearch -v              # hepsi (11)
```

Canlı doğrulama da yapıldı: dolu key ile çalıştırılınca erken dönüp duplicate üretmedi.

## Bonus: langsmith pytest guard

Bu iş sırasında keşfedildi: `langchain` bağımlılığıyla transitif gelen `langsmith` paketinin pytest eklentisi bazı ortamlarda import aşamasında **pytest'i sessizce blokluyor**. `pyproject.toml`'a eklendi:

```toml
[tool.pytest.ini_options]
addopts = "-p no:langsmith_plugin"
```

Unit testler için o eklentinin hiçbir işlevi yok; guard herkesi bu tuzağa karşı korur.

## Bilinen sınırlamalar

- İki uygulama örneği aynı anda ilk kez çalışırsa yarış koşuluyla iki key üretilebilir (dağıtık kilit yok) — tek örnek varsayımı
- Farklı isimlerle elle oluşturulmuş eski key'ler temizlenmez, sadece `siphai-case-writer` isimliler yönetilir
- Henüz lifespan'a bağlanmadı — çağrı sorumluluğu çağırandadır
- CA cert verilmediyse `verify_certs=False` ile bağlanır (servisin önceden var olan davranışı, bu işle değişmedi)
