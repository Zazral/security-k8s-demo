"""
API Gateway Microservice
- Точка входа для всех запросов
- Валидация токенов через IAM
- Маршрутизация запросов к другим сервисам
- Логирование и мониторинг
"""

from flask import Flask, request, jsonify
from functools import wraps
import requests
import logging
from datetime import datetime
from prometheus_client import Counter, Histogram, generate_latest
import time
import os

app = Flask(__name__)

# Конфигурация
SERVICE_NAME = "api-gateway"
LOG_SERVICE_URL = os.getenv("LOG_SERVICE_URL", "http://localhost:5003")
IAM_SERVICE_URL = os.getenv("IAM_SERVICE_URL", "http://localhost:5002")
POLICY_SERVICE_URL = os.getenv("POLICY_SERVICE_URL", "http://localhost:5001")

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Prometheus метрики
REQUEST_COUNT = Counter(
    'gateway_requests_total',
    'Total requests to API Gateway',
    ['method', 'endpoint', 'status']
)
REQUEST_DURATION = Histogram(
    'gateway_request_duration_seconds',
    'Request duration in seconds',
    ['method', 'endpoint']
)
UNAUTHORIZED_ATTEMPTS = Counter(
    'gateway_unauthorized_attempts_total',
    'Total unauthorized access attempts',
    ['endpoint', 'reason']
)

# ============================================================================
# MIDDLEWARE ДЛЯ ВАЛИДАЦИИ ТОКЕНОВ
# ============================================================================

def token_required(f):
    """Декоратор для проверки токена перед доступом к защищенным endpoint'ам"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token:
            logger.warning(f"Unauthorized access attempt to {request.path} - no token")
            UNAUTHORIZED_ATTEMPTS.labels(
                endpoint=request.path,
                reason='no_token'
            ).inc()
            return jsonify({'error': 'Missing authorization token'}), 401
        
        try:
            # Извлечение токена из "Bearer <token>"
            token = token.split(' ')[1] if ' ' in token else token
            
            # Валидация токена в IAM Service
            response = requests.get(
                f"{IAM_SERVICE_URL}/validate",
                headers={'Authorization': f'Bearer {token}'},
                timeout=5
            )
            
            if response.status_code != 200:
                logger.warning(f"Invalid token attempt: {response.text}")
                UNAUTHORIZED_ATTEMPTS.labels(
                    endpoint=request.path,
                    reason='invalid_token'
                ).inc()
                return jsonify({'error': 'Invalid token'}), 401
            
            # Сохранение информации о пользователе в контексте запроса
            request.user = response.json().get('user')
            
        except requests.RequestException as e:
            logger.error(f"IAM Service error: {str(e)}")
            return jsonify({'error': 'Authentication service unavailable'}), 503
        except Exception as e:
            logger.error(f"Token validation error: {str(e)}")
            UNAUTHORIZED_ATTEMPTS.labels(
                endpoint=request.path,
                reason='validation_error'
            ).inc()
            return jsonify({'error': 'Token validation failed'}), 401
        
        return f(*args, **kwargs)
    
    return decorated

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

@app.route('/gateway/status', methods=['GET'])
def gateway_status():
    """Статус API Gateway"""
    return jsonify({
        'service': SERVICE_NAME,
        'status': 'operational',
        'connected_services': {
            'iam': check_service_health(IAM_SERVICE_URL),
            'policy': check_service_health(POLICY_SERVICE_URL),
            'logging': check_service_health(LOG_SERVICE_URL)
        }
    }), 200

# ============================================================================
# POLICY MANAGEMENT ENDPOINTS (маршрутизация)
# ============================================================================

@app.route('/policies', methods=['GET'])
@token_required
def get_policies():
    """Получить все политики доступа"""
    start_time = time.time()
    try:
        response = requests.get(
            f"{POLICY_SERVICE_URL}/policies",
            headers={'Authorization': request.headers.get('Authorization')},
            timeout=5
        )
        status_code = response.status_code
        REQUEST_COUNT.labels(
            method='GET',
            endpoint='/policies',
            status=status_code
        ).inc()
        return response.json(), status_code
    except Exception as e:
        logger.error(f"Error fetching policies: {str(e)}")
        REQUEST_COUNT.labels(method='GET', endpoint='/policies', status=500).inc()
        return jsonify({'error': 'Policy service unavailable'}), 503
    finally:
        duration = time.time() - start_time
        REQUEST_DURATION.labels(method='GET', endpoint='/policies').observe(duration)

@app.route('/policies', methods=['POST'])
@token_required
def create_policy():
    """Создать новую политику доступа"""
    start_time = time.time()
    try:
        policy_data = request.get_json()
        
        # Логирование попытки создания политики
        logger.info(f"Policy creation request from {request.user}: {policy_data}")
        
        # Передача запроса в Policy Management Service
        response = requests.post(
            f"{POLICY_SERVICE_URL}/policies",
            json=policy_data,
            headers={'Authorization': request.headers.get('Authorization')},
            timeout=5
        )
        
        status_code = response.status_code
        REQUEST_COUNT.labels(
            method='POST',
            endpoint='/policies',
            status=status_code
        ).inc()
        
        return response.json(), status_code
    except Exception as e:
        logger.error(f"Error creating policy: {str(e)}")
        REQUEST_COUNT.labels(method='POST', endpoint='/policies', status=500).inc()
        return jsonify({'error': 'Policy service unavailable'}), 503
    finally:
        duration = time.time() - start_time
        REQUEST_DURATION.labels(method='POST', endpoint='/policies').observe(duration)

@app.route('/policies/<int:policy_id>', methods=['PUT'])
@token_required
def update_policy(policy_id):
    """Обновить политику доступа"""
    start_time = time.time()
    try:
        policy_data = request.get_json()
        logger.info(f"Policy update request for policy_id={policy_id} from {request.user}")
        
        response = requests.put(
            f"{POLICY_SERVICE_URL}/policies/{policy_id}",
            json=policy_data,
            headers={'Authorization': request.headers.get('Authorization')},
            timeout=5
        )
        
        status_code = response.status_code
        REQUEST_COUNT.labels(
            method='PUT',
            endpoint='/policies/<id>',
            status=status_code
        ).inc()
        
        return response.json(), status_code
    except Exception as e:
        logger.error(f"Error updating policy: {str(e)}")
        REQUEST_COUNT.labels(method='PUT', endpoint='/policies/<id>', status=500).inc()
        return jsonify({'error': 'Policy service unavailable'}), 503
    finally:
        duration = time.time() - start_time
        REQUEST_DURATION.labels(method='PUT', endpoint='/policies/<id>').observe(duration)

@app.route('/policies/<int:policy_id>', methods=['DELETE'])
@token_required
def delete_policy(policy_id):
    """Удалить политику доступа"""
    start_time = time.time()
    try:
        logger.info(f"Policy deletion request for policy_id={policy_id} from {request.user}")
        
        response = requests.delete(
            f"{POLICY_SERVICE_URL}/policies/{policy_id}",
            headers={'Authorization': request.headers.get('Authorization')},
            timeout=5
        )
        
        status_code = response.status_code
        REQUEST_COUNT.labels(
            method='DELETE',
            endpoint='/policies/<id>',
            status=status_code
        ).inc()
        
        return response.json(), status_code
    except Exception as e:
        logger.error(f"Error deleting policy: {str(e)}")
        REQUEST_COUNT.labels(method='DELETE', endpoint='/policies/<id>', status=500).inc()
        return jsonify({'error': 'Policy service unavailable'}), 503
    finally:
        duration = time.time() - start_time
        REQUEST_DURATION.labels(method='DELETE', endpoint='/policies/<id>').observe(duration)

# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    REQUEST_COUNT.labels(method=request.method, endpoint=request.path, status=404).inc()
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    REQUEST_COUNT.labels(method=request.method, endpoint=request.path, status=500).inc()
    logger.error(f"Internal server error: {str(error)}")
    return jsonify({'error': 'Internal server error'}), 500

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def check_service_health(service_url):
    """Проверка здоровья другого микросервиса"""
    try:
        response = requests.get(f"{service_url}/health", timeout=2)
        return "healthy" if response.status_code == 200 else "unhealthy"
    except:
        return "unreachable"

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    PORT = int(os.getenv('PORT', 5000))
    DEBUG = os.getenv('DEBUG', 'False') == 'True'
    logger.info(f"Starting API Gateway on port {PORT}")
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
