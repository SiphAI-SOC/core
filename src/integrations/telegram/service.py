# TODO: telegram.Bot import et
# TODO: telegram.error.TelegramError import et
# TODO: structlog import et
# TODO: Settings'i import et


class TelegramService:
    def __init__(self, settings):
        # TODO: settings'i kaydet
        # TODO: Bot(token=...) ile bot oluştur
        # TODO: chat_id'yi kaydet
        pass

    async def send_alert(self, alert: dict) -> bool:
        # TODO: _format_alert_message() ile mesajı oluştur
        # TODO: _send_message() ile gönder
        pass

    async def send_case_notification(self, case: dict) -> bool:
        # TODO: _format_case_message() ile mesajı oluştur
        # TODO: _send_message() ile gönder
        pass

    async def _send_message(self, message: str) -> bool:
        # TODO: await bot.send_message() çağır
        # TODO: chat_id, text, parse_mode="Markdown" ver
        # TODO: Başarılıysa True, TelegramError alırsan False döndür
        pass

    def _format_alert_message(self, alert: dict) -> str:
        # TODO: severity'a göre emoji seç (low=🟢, medium=🟡, high=🟠, critical=🔴)
        # TODO: Alert'ten field'ları çıkar (rule_name, source_ip, dest_ip, timestamp, alert_id, host_name, message)
        # TODO: Markdown formatında string oluştur
        # TODO: Sonuna komut ekle: /status {alert_id} new|resolved|false_positive
        pass

    def _format_case_message(self, case: dict) -> str:
        # TODO: severity'a göre emoji seç
        # TODO: Case'ten field'ları çıkar (title, description, severity, status, case_id, alert_count)
        # TODO: Markdown formatında string oluştur
        pass
