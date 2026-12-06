import logging
import hashlib
import requests  # импортируем для демонстрации реальных вызовов API

class SecurityIntegrations:
    def __init__(self):
        # Эндпоинты API (в реальности берутся из переменных окружения)
        self.misp_api_url = "https://misp.example.com/events/restSearch"
        self.otx_api_url = "https://otx.alienvault.com/api/v1/indicators/IPv4/"
        # Список «плохих» IP для имитации работы Threat Intelligence
        self.known_malicious_ips = {"10.0.0.99", "185.220.101.1", "45.155.205.233"}

    def verify_biometric(self, user_id: str, biometric_hash: str) -> bool:
        """Интеграция с системой биометрической аутентификации (Задание 3)"""
        # В реальности здесь запрос к API СКУД или Active Directory
        expected_hash = hashlib.sha256(f"secure_bio_{user_id}".encode()).hexdigest()
        is_valid = (biometric_hash == expected_hash)

        if is_valid:
            logging.info(f"Биометрия успешна: {user_id}")
        else:
            logging.warning(f"Отказ в биометрии: {user_id}")
        return is_valid

    def check_threat_intelligence(self, ip_address: str, provider: str = "OTX") -> dict:
        """Проверка IP по базам угроз MISP / AlienVault OTX (Задание 3)"""
        logging.info(f"Проверка IP {ip_address} в базе {provider}...")

        # Имитация ответа API: сверяем с локальной «черной базой»
        if ip_address in self.known_malicious_ips:
            mock_response = {
                "pulses": [{"name": "Known Botnet C2", "count": 1}],
                "provider": provider
            }
            logging.critical(f"IP {ip_address} найден в черных списках!")
            return {"threat_level": "HIGH", "details": mock_response}

        return {"threat_level": "NONE", "details": {"pulses": []}}

    def upload_logs_to_cloud(self, log_file: str, provider: str = "AWS") -> bool:
        """Выгрузка журналов аудита в облако (AWS S3 / Azure Blob) (Задание 3)"""
        logging.info(f"Выгрузка {log_file} в облако {provider}...")
        # В реальности:
        # AWS:   boto3.client('s3').upload_file(log_file, 'my-bucket', 'audit.log')
        # Azure: BlobServiceClient(...).get_blob_client('audit.log').upload_blob(...)
        print(f"Логи успешно отправлены в {provider}")
        return True


if __name__ == "__main__":
    # Настраиваем логирование локально для теста модуля
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s"
    )

    integ = SecurityIntegrations()

    print("\n=== ТЕСТ 1: Биометрическая аутентификация ===")
    correct_hash = hashlib.sha256(b"secure_bio_user001").hexdigest()
    integ.verify_biometric("user001", correct_hash)        # успех
    integ.verify_biometric("user001", "wrong_hash_123")    # отказ

    print("\n=== ТЕСТ 2: Проверка IP по базам угроз ===")
    print("8.8.8.8  →", integ.check_threat_intelligence("8.8.8.8")["threat_level"])
    print("10.0.0.99 →", integ.check_threat_intelligence("10.0.0.99")["threat_level"])

    print("\n=== ТЕСТ 3: Выгрузка логов в облако ===")
    integ.upload_logs_to_cloud("security_audit.log", provider="AWS")
    integ.upload_logs_to_cloud("security_audit.log", provider="Azure")