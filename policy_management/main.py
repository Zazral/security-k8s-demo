"""
Policy Management Service - ГЛАВНЫЙ МИКРОСЕРВИС ЗАЩИТЫ
- Управление политиками доступа
- Валидация правил (синтаксис, IP, порты)
- Применение политик к системе
- Логирование и метрики безопасности
"""

from flask import Flask, request, jsonify
import os
import logging
from datetime import datetime
from prometheus_client import Counter, Gauge, Histogram, generate_latest
import requests
import time
import json
import re

app = Flask(__name__)

# Конфигурация
SERVICE_NAME = "policy-management"
LOG_SERVICE_URL = os.getenv("LOG_SERVICE_URL", "http://localhost:5003")

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In-memory хранилище политик
POLICIES_DB = {}
POLICY_COUNTER = 0

# Prometheus метрики - БЕЗОПАСНОСТЬ
POLICIES_TOTAL = Counter(
    'policies_total',
    'Total policies created',
    ['status']
)
POLICIES_ACTIVE = Gauge(
    'policies_active_count',
    'Number of active policies'
)
POLICY_VIOLATIONS = Counter(
    'policy_violations_total',
    'Total policy violations detected',
    ['policy_id', 'violation_type']
)
POLICY_VALIDATION_ERRORS = Counter(
    'policy_validation_errors_total',
    'Total policy validation errors',
    ['error_type']
)
REQUEST_DURATION = Histogram(
    'policy_service_request_duration_seconds',
    'Request duration in seconds',
    ['method', 'endpoint']
)

# ============================================================================
# ВАЛИДАЦИЯ ПОЛИТИК - МЕХАНИЗМ ЗАЩИТЫ
# ============================================================================

class PolicyValidator:
    """Валидатор для проверки корректности политик доступа"""
    
    @staticmethod
    def validate_policy(policy_data):
        """
        Валидация политики по следующим критериям:
        - Наличие обязательных полей
        - Корректность IP адресов
        - Корректность портов
        - Корректность протокола
        
        Returns: (is_valid, error_message)
        """
        try:
            # Проверка обязательных полей
            required_fields = ['name', 'source_ip', 'destination_port', 'action']
            for field in required_fields:
                if field not in policy_data:
                    POLICY_VALIDATION_ERRORS.labels(error_type='missing_field').inc()
                    return False, f"Missing required field: {field}"
            
            # Валидация IP адреса (CIDR или single IP)
            if not PolicyValidator.validate_ip_range(policy_data['source_ip']):
                POLICY_VALIDATION_ERRORS.labels(error_type='invalid_ip').inc()
                return False, f"Invalid IP range: {policy_data['source_ip']}"
            
            # Валидация порта (может быть число или диапазон)
            if not PolicyValidator.validate_port(policy_data['destination_port']):
                POLICY_VALIDATION_ERRORS.labels(error_type='invalid_port').inc()
                return False, f"Invalid port: {policy_data['destination_port']}"
            
            # Валидация действия (allow, deny, log)
            if policy_data['action'] not in ['allow', 'deny', 'log']:
                POLICY_VALIDATION_ERRORS.labels(error_type='invalid_action').inc()
                return False, f"Invalid action: {policy_data['action']}. Allowed: allow, deny, log"
            
            # Валидация протокола (если указан)
            if 'protocol' in policy_data:
                if policy_data['protocol'] not in ['tcp', 'udp', 'icmp', 'all']:
                    POLICY_VALIDATION_ERRORS.labels(error_type='invalid_protocol').inc()
                    return False, f"Invalid protocol: {policy_data['protocol']}"
            
            return True, "Policy is valid"
        
        except Exception as e:
            POLICY_VALIDATION_ERRORS.labels(error_type='validation_exception').inc()
            return False, str(e)
    
    @staticmethod
    def validate_ip_range(ip_range):
        """Проверка корректности IP адреса или CIDR диапазона"""
        # Простая проверка (в production использовать ipaddress библиотеку)
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$'
        return re.match(ip_pattern, ip_range) is not None
    
    @staticmethod
    def validate_port(port):
        """Проверка корректности номера порта или диапазона"""
        try:
            if '-' in str(port):
                start, end = port.split('-')
                start, end = int(start), int(end)
                return 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end
            else:
                port_num = int(port)
                return 1 <= port_num <= 65535
        except:
            return False

# ============================================================================
# МАРШРУТЫ
# ============================================================================

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': SERVICE_NAME,
        'timestamp': datetime.utcnow().isoformat()
    }), 200

@app.route('/metrics', methods=['GET'])
def metrics():
    """Prometheus metrics endpoint"""
    return generate_latest()

@app.route('/policies', methods=['GET'])
def get_policies():
    """Получить все политики"""
    start_time = time.time()
    try:
        policies_list = list(POLICIES_DB.values())
        logger.info(f"Retrieved {len(policies_list)} policies")
        REQUEST_DURATION.labels(method='GET', endpoint='/policies').observe(
            time.time() - start_time
        )
        return jsonify({'policies': policies_list, 'total': len(policies_list)}), 200
    except Exception as e:
        logger.error(f"Error retrieving policies: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/policies', methods=['POST'])
def create_policy():
    """
    ГЛАВНЫЙ ENDPOINT ЗАЩИТЫ - Создать новую политику
    
    Запрос:
    {
        "name": "Allow Admin Access",
        "source_ip": "192.168.1.0/24",
        "destination_port": "22",
        "protocol": "tcp",
        "action": "allow",
        "description": "Allow SSH from admin network"
    }
    """
    start_time = time.time()
    try:
        policy_data = request.get_json()
        
        # ⭐ ВАЛИДАЦИЯ ПОЛИТИКИ - МЕХАНИЗМ ЗАЩИТЫ
        is_valid, message = PolicyValidator.validate_policy(policy_data)
        
        if not is_valid:
            logger.warning(f"Policy validation failed: {message}")
            POLICIES_TOTAL.labels(status='invalid').inc()
            REQUEST_DURATION.labels(method='POST', endpoint='/policies').observe(
                time.time() - start_time
            )
            return jsonify({'error': message}), 400
        
        # Создание политики в БД
        global POLICY_COUNTER
        POLICY_COUNTER += 1
        policy_id = POLICY_COUNTER
        
        policy = {
            'id': policy_id,
            'name': policy_data.get('name'),
            'source_ip': policy_data.get('source_ip'),
            'destination_port': policy_data.get('destination_port'),
            'protocol': policy_data.get('protocol', 'tcp'),
            'action': policy_data.get('action'),
            'description': policy_data.get('description', ''),
            'created_at': datetime.utcnow().isoformat(),
            'status': 'active'
        }
        
        POLICIES_DB[policy_id] = policy
        POLICIES_ACTIVE.set(len(POLICIES_DB))
        POLICIES_TOTAL.labels(status='created').inc()
        
        # Логирование события создания политики
        log_event = {
            'event_type': 'POLICY_CREATED',
            'policy_id': policy_id,
            'policy_name': policy['name'],
            'source_ip': policy['source_ip'],
            'destination_port': policy['destination_port'],
            'action': policy['action'],
            'timestamp': datetime.utcnow().isoformat()
        }
        
        log_to_service(log_event)
        logger.info(f"Policy created successfully: ID={policy_id}, Name={policy['name']}")
        
        REQUEST_DURATION.labels(method='POST', endpoint='/policies').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'success': True,
            'policy_id': policy_id,
            'policy': policy
        }), 201
    
    except Exception as e:
        logger.error(f"Error creating policy: {str(e)}")
        POLICIES_TOTAL.labels(status='error').inc()
        REQUEST_DURATION.labels(method='POST', endpoint='/policies').observe(
            time.time() - start_time
        )
        return jsonify({'error': str(e)}), 500

@app.route('/policies/<int:policy_id>', methods=['GET'])
def get_policy(policy_id):
    """Получить политику по ID"""
    start_time = time.time()
    try:
        if policy_id not in POLICIES_DB:
            return jsonify({'error': 'Policy not found'}), 404
        
        REQUEST_DURATION.labels(method='GET', endpoint='/policies/<id>').observe(
            time.time() - start_time
        )
        return jsonify(POLICIES_DB[policy_id]), 200
    except Exception as e:
        logger.error(f"Error retrieving policy {policy_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/policies/<int:policy_id>', methods=['PUT'])
def update_policy(policy_id):
    """Обновить политику"""
    start_time = time.time()
    try:
        if policy_id not in POLICIES_DB:
            return jsonify({'error': 'Policy not found'}), 404
        
        policy_data = request.get_json()
        
        # Валидация новых данных
        is_valid, message = PolicyValidator.validate_policy(policy_data)
        if not is_valid:
            logger.warning(f"Policy update validation failed: {message}")
            return jsonify({'error': message}), 400
        
        # Обновление политики
        POLICIES_DB[policy_id].update(policy_data)
        POLICIES_DB[policy_id]['updated_at'] = datetime.utcnow().isoformat()
        
        # Логирование события обновления
        log_event = {
            'event_type': 'POLICY_UPDATED',
            'policy_id': policy_id,
            'timestamp': datetime.utcnow().isoformat()
        }
        log_to_service(log_event)
        
        logger.info(f"Policy {policy_id} updated successfully")
        REQUEST_DURATION.labels(method='PUT', endpoint='/policies/<id>').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'success': True,
            'policy': POLICIES_DB[policy_id]
        }), 200
    
    except Exception as e:
        logger.error(f"Error updating policy {policy_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/policies/<int:policy_id>', methods=['DELETE'])
def delete_policy(policy_id):
    """Удалить политику"""
    start_time = time.time()
    try:
        if policy_id not in POLICIES_DB:
            return jsonify({'error': 'Policy not found'}), 404
        
        deleted_policy = POLICIES_DB.pop(policy_id)
        POLICIES_ACTIVE.set(len(POLICIES_DB))
        
        # Логирование события удаления
        log_event = {
            'event_type': 'POLICY_DELETED',
            'policy_id': policy_id,
            'policy_name': deleted_policy['name'],
            'timestamp': datetime.utcnow().isoformat()
        }
        log_to_service(log_event)
        
        logger.info(f"Policy {policy_id} deleted successfully")
        REQUEST_DURATION.labels(method='DELETE', endpoint='/policies/<id>').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'success': True,
            'message': f'Policy {policy_id} deleted'
        }), 200
    
    except Exception as e:
        logger.error(f"Error deleting policy {policy_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/policies/test/violation', methods=['POST'])
def simulate_violation():
    """Endpoint для тестирования - имитация нарушения политики"""
    try:
        violation_data = request.get_json()
        policy_id = violation_data.get('policy_id')
        violation_type = violation_data.get('type', 'unauthorized_access')
        
        POLICY_VIOLATIONS.labels(
            policy_id=policy_id,
            violation_type=violation_type
        ).inc()
        
        logger.warning(f"SECURITY VIOLATION: policy_id={policy_id}, type={violation_type}")
        
        log_event = {
            'event_type': 'POLICY_VIOLATION',
            'policy_id': policy_id,
            'violation_type': violation_type,
            'timestamp': datetime.utcnow().isoformat()
        }
        log_to_service(log_event)
        
        return jsonify({
            'success': True,
            'message': 'Violation recorded'
        }), 200
    
    except Exception as e:
        logger.error(f"Error simulating violation: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def log_to_service(event):
    """Отправить событие в Logging & Analytics Service"""
    try:
        requests.post(
            f"{LOG_SERVICE_URL}/events",
            json=event,
            timeout=3
        )
    except Exception as e:
        logger.warning(f"Could not log event to service: {str(e)}")

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    PORT = int(os.getenv('PORT', 5001))
    DEBUG = os.getenv('DEBUG', 'False') == 'True'
    logger.info(f"Starting Policy Management Service on port {PORT}")
    logger.info("⭐ This service implements the MAIN SECURITY MECHANISM")
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
