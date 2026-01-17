"""
Unit тесты для микросервисов
Запуск: pytest test_security.py -v
"""

import pytest
import requests
import json
from datetime import datetime

# ============================================================================
# КОНФИГУРАЦИЯ
# ============================================================================

API_GATEWAY_URL = "http://localhost:5000"
POLICY_SERVICE_URL = "http://localhost:5001"
IAM_SERVICE_URL = "http://localhost:5002"
LOGGING_SERVICE_URL = "http://localhost:5003"

# Тестовые учетные данные
TEST_USER = "admin"
TEST_PASSWORD = "admin123"
TEST_TOKEN = None

# ============================================================================
# FIXTURES
# ============================================================================

@pytest.fixture(scope="session", autouse=True)
def setup_token():
    """Получить токен перед запуском тестов"""
    global TEST_TOKEN
    response = requests.post(
        f"{IAM_SERVICE_URL}/login",
        json={
            "username": TEST_USER,
            "password": TEST_PASSWORD
        }
    )
    assert response.status_code == 200
    TEST_TOKEN = response.json()['token']
    return TEST_TOKEN

# ============================================================================
# ТЕСТЫ HEALTH CHECK
# ============================================================================

class TestHealthChecks:
    """Проверка здоровья микросервисов"""
    
    def test_api_gateway_health(self):
        """API Gateway должен быть здоров"""
        response = requests.get(f"{API_GATEWAY_URL}/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
        assert data['service'] == 'api-gateway'
    
    def test_policy_management_health(self):
        """Policy Management Service должен быть здоров"""
        response = requests.get(f"{POLICY_SERVICE_URL}/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
        assert data['service'] == 'policy-management'
    
    def test_iam_health(self):
        """Identity & Access Service должен быть здоров"""
        response = requests.get(f"{IAM_SERVICE_URL}/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'
        assert data['service'] == 'identity-access'
    
    def test_logging_health(self):
        """Logging Service должен быть здоров"""
        response = requests.get(f"{LOGGING_SERVICE_URL}/health")
        assert response.status_code == 200
        data = response.json()
        assert data['status'] == 'healthy'

# ============================================================================
# ТЕСТЫ АУТЕНТИФИКАЦИИ (IAM)
# ============================================================================

class TestAuthentication:
    """Тесты аутентификации и авторизации"""
    
    def test_login_success(self):
        """Успешный вход с правильными учетными данными"""
        response = requests.post(
            f"{IAM_SERVICE_URL}/login",
            json={"username": TEST_USER, "password": TEST_PASSWORD}
        )
        assert response.status_code == 200
        data = response.json()
        assert data['success'] == True
        assert 'token' in data
        assert data['user'] == TEST_USER
    
    def test_login_invalid_password(self):
        """Вход с неправильным паролем"""
        response = requests.post(
            f"{IAM_SERVICE_URL}/login",
            json={"username": TEST_USER, "password": "wrong_password"}
        )
        assert response.status_code == 401
        data = response.json()
        assert 'error' in data
    
    def test_login_missing_credentials(self):
        """Вход без учетных данных"""
        response = requests.post(
            f"{IAM_SERVICE_URL}/login",
            json={}
        )
        assert response.status_code == 400
    
    def test_token_validation_valid(self):
        """Валидация корректного токена"""
        response = requests.get(
            f"{IAM_SERVICE_URL}/validate",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        assert response.status_code == 200
        data = response.json()
        assert data['valid'] == True
    
    def test_token_validation_missing(self):
        """Валидация отсутствующего токена"""
        response = requests.get(f"{IAM_SERVICE_URL}/validate")
        assert response.status_code == 401
    
    def test_token_validation_invalid(self):
        """Валидация невалидного токена"""
        response = requests.get(
            f"{IAM_SERVICE_URL}/validate",
            headers={"Authorization": "Bearer invalid_token_here"}
        )
        assert response.status_code == 401

# ============================================================================
# ТЕСТЫ УПРАВЛЕНИЯ ПОЛИТИКАМИ (Policy Management)
# ============================================================================

class TestPolicyManagement:
    """Тесты управления политиками доступа - ГЛАВНЫЙ МЕХАНИЗМ ЗАЩИТЫ"""
    
    @pytest.fixture(autouse=True)
    def cleanup(self):
        """Очистить логи перед каждым тестом"""
        yield
        requests.delete(f"{LOGGING_SERVICE_URL}/clear")
    
    def test_create_policy_valid(self):
        """Создание политики с валидными параметрами"""
        policy = {
            "name": "Test Policy - Allow SSH",
            "source_ip": "192.168.1.0/24",
            "destination_port": "22",
            "protocol": "tcp",
            "action": "allow",
            "description": "Allow SSH from admin network"
        }
        
        response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert response.status_code == 201
        data = response.json()
        assert data['success'] == True
        assert 'policy_id' in data
        assert data['policy']['name'] == policy['name']
    
    def test_create_policy_invalid_ip(self):
        """Попытка создания политики с невалидным IP"""
        policy = {
            "name": "Invalid IP Policy",
            "source_ip": "invalid_ip_address",
            "destination_port": "22",
            "protocol": "tcp",
            "action": "allow"
        }
        
        response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert response.status_code == 400
        data = response.json()
        assert 'error' in data
    
    def test_create_policy_invalid_port(self):
        """Попытка создания политики с невалидным портом"""
        policy = {
            "name": "Invalid Port Policy",
            "source_ip": "192.168.1.0/24",
            "destination_port": "99999",  # Слишком большой порт
            "protocol": "tcp",
            "action": "allow"
        }
        
        response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert response.status_code == 400
    
    def test_create_policy_invalid_action(self):
        """Попытка создания политики с невалидным действием"""
        policy = {
            "name": "Invalid Action Policy",
            "source_ip": "192.168.1.0/24",
            "destination_port": "22",
            "protocol": "tcp",
            "action": "invalid_action"
        }
        
        response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert response.status_code == 400
    
    def test_get_policies(self):
        """Получение списка политик"""
        response = requests.get(
            f"{API_GATEWAY_URL}/policies",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert 'policies' in data
        assert 'total' in data
    
    def test_get_policy_by_id(self):
        """Получение политики по ID"""
        # Создание политики
        policy = {
            "name": "Test Policy for Retrieval",
            "source_ip": "10.0.0.0/8",
            "destination_port": "443",
            "protocol": "tcp",
            "action": "deny"
        }
        
        create_response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        policy_id = create_response.json()['policy_id']
        
        # Получение политики
        get_response = requests.get(
            f"{API_GATEWAY_URL}/policies/{policy_id}",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert get_response.status_code == 200
        data = get_response.json()
        assert data['id'] == policy_id
        assert data['name'] == policy['name']
    
    def test_update_policy(self):
        """Обновление политики"""
        # Создание политики
        policy = {
            "name": "Policy to Update",
            "source_ip": "172.16.0.0/12",
            "destination_port": "8080",
            "protocol": "tcp",
            "action": "allow"
        }
        
        create_response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        policy_id = create_response.json()['policy_id']
        
        # Обновление политики
        updated_policy = {
            "name": "Updated Policy",
            "source_ip": "172.16.0.0/12",
            "destination_port": "8080",
            "protocol": "tcp",
            "action": "deny"
        }
        
        update_response = requests.put(
            f"{API_GATEWAY_URL}/policies/{policy_id}",
            json=updated_policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert update_response.status_code == 200
        data = update_response.json()
        assert data['policy']['action'] == 'deny'
    
    def test_delete_policy(self):
        """Удаление политики"""
        # Создание политики
        policy = {
            "name": "Policy to Delete",
            "source_ip": "192.0.2.0/24",
            "destination_port": "25",
            "protocol": "tcp",
            "action": "deny"
        }
        
        create_response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        policy_id = create_response.json()['policy_id']
        
        # Удаление политики
        delete_response = requests.delete(
            f"{API_GATEWAY_URL}/policies/{policy_id}",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert delete_response.status_code == 200
        
        # Проверка, что политика удалена
        get_response = requests.get(
            f"{API_GATEWAY_URL}/policies/{policy_id}",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        
        assert get_response.status_code == 404

# ============================================================================
# ТЕСТЫ БЕЗОПАСНОСТИ (Security Tests)
# ============================================================================

class TestSecurityMechanisms:
    """Тесты механизмов безопасности"""
    
    def test_unauthorized_access_without_token(self):
        """Попытка доступа без токена должна быть отклонена"""
        response = requests.get(f"{API_GATEWAY_URL}/policies")
        assert response.status_code == 401
    
    def test_unauthorized_access_invalid_token(self):
        """Попытка доступа с невалидным токеном должна быть отклонена"""
        response = requests.get(
            f"{API_GATEWAY_URL}/policies",
            headers={"Authorization": "Bearer invalid_token"}
        )
        assert response.status_code == 401
    
    def test_policy_creation_requires_validation(self):
        """Все политики должны быть валидированы перед созданием"""
        # Попытка создать политику с отсутствующими полями
        response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json={"name": "Incomplete Policy"},
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        assert response.status_code == 400
    
    def test_security_event_logging(self):
        """Попытка несанкционированного доступа должна логироваться"""
        # Запрос без токена
        requests.get(f"{API_GATEWAY_URL}/policies")
        
        # Проверка логов безопасности
        response = requests.get(f"{LOGGING_SERVICE_URL}/security-events")
        assert response.status_code == 200
        data = response.json()
        security_events = data.get('security_events', [])
        
        # Должны быть события об попыткахь несанкционированного доступа
        unauthorized_events = [
            e for e in security_events 
            if 'UNAUTHORIZED' in e.get('event_type', '')
        ]
        assert len(unauthorized_events) > 0

# ============================================================================
# ТЕСТЫ МОНИТОРИНГА
# ============================================================================

class TestMonitoring:
    """Тесты метрик и мониторинга"""
    
    def test_prometheus_metrics_available(self):
        """Prometheus метрики должны быть доступны"""
        response = requests.get(f"{API_GATEWAY_URL}/metrics")
        assert response.status_code == 200
        assert b'gateway_requests_total' in response.content
    
    def test_analytics_available(self):
        """Analytics должны быть доступны"""
        response = requests.get(f"{LOGGING_SERVICE_URL}/analytics")
        assert response.status_code == 200
        data = response.json()
        assert 'total_events' in data
        assert 'security_events' in data

# ============================================================================
# ИНТЕГРАЦИОННЫЕ ТЕСТЫ
# ============================================================================

class TestIntegration:
    """Интеграционные тесты между микросервисами"""
    
    def test_full_workflow(self):
        """Полный workflow: логин -> создание политики -> получение политики"""
        # 1. Логин
        login_response = requests.post(
            f"{IAM_SERVICE_URL}/login",
            json={"username": TEST_USER, "password": TEST_PASSWORD}
        )
        assert login_response.status_code == 200
        token = login_response.json()['token']
        
        # 2. Создание политики
        policy = {
            "name": "Integration Test Policy",
            "source_ip": "203.0.113.0/24",
            "destination_port": "443",
            "protocol": "tcp",
            "action": "allow"
        }
        
        create_response = requests.post(
            f"{API_GATEWAY_URL}/policies",
            json=policy,
            headers={"Authorization": f"Bearer {token}"}
        )
        assert create_response.status_code == 201
        policy_id = create_response.json()['policy_id']
        
        # 3. Получение политики
        get_response = requests.get(
            f"{API_GATEWAY_URL}/policies/{policy_id}",
            headers={"Authorization": f"Bearer {token}"}
        )
        assert get_response.status_code == 200
        
        # 4. Проверка логирования
        analytics_response = requests.get(f"{LOGGING_SERVICE_URL}/analytics")
        assert analytics_response.status_code == 200
        data = analytics_response.json()
        assert data['total_events'] > 0

# ============================================================================
# LOAD ТЕСТЫ
# ============================================================================

class TestPerformance:
    """Тесты производительности"""
    
    def test_concurrent_policy_creation(self):
        """Создание нескольких политик параллельно"""
        import concurrent.futures
        
        def create_policy(i):
            policy = {
                "name": f"Load Test Policy {i}",
                "source_ip": f"192.168.{i}.0/24",
                "destination_port": str(5000 + i),
                "protocol": "tcp",
                "action": "allow"
            }
            return requests.post(
                f"{API_GATEWAY_URL}/policies",
                json=policy,
                headers={"Authorization": f"Bearer {TEST_TOKEN}"}
            )
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(create_policy, range(10)))
        
        success_count = sum(1 for r in results if r.status_code == 201)
        assert success_count == 10
    
    def test_response_time(self):
        """Время ответа API должно быть < 500ms"""
        import time
        
        start = time.time()
        response = requests.get(
            f"{API_GATEWAY_URL}/policies",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"}
        )
        duration = time.time() - start
        
        assert response.status_code == 200
        assert duration < 0.5  # 500ms

# ============================================================================
# ЗАПУСК ТЕСТОВ
# ============================================================================

if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
