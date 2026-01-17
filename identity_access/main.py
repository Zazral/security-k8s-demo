"""
Identity & Access Service (IAM)
- Аутентификация пользователей
- Валидация токенов
- Авторизация запросов
"""

from flask import Flask, request, jsonify
import os
import logging
from datetime import datetime, timedelta
from prometheus_client import Counter, Histogram, generate_latest
import jwt
import hashlib
import time

app = Flask(__name__)

# Конфигурация
SERVICE_NAME = "identity-access"
SECRET_KEY = os.getenv('SECRET_KEY', 'your-secret-key-change-in-production')
LOG_SERVICE_URL = os.getenv("LOG_SERVICE_URL", "http://localhost:5003")

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In-memory пользователи (в production - БД)
USERS_DB = {
    'admin': {
        'password_hash': hashlib.sha256('admin123'.encode()).hexdigest(),
        'role': 'admin',
        'active': True
    },
    'user': {
        'password_hash': hashlib.sha256('user123'.encode()).hexdigest(),
        'role': 'user',
        'active': True
    }
}

# Prometheus метрики
AUTH_ATTEMPTS = Counter(
    'auth_total',
    'Total authentication attempts',
    ['status']
)
TOKEN_VALIDATIONS = Counter(
    'token_validations_total',
    'Total token validations',
    ['result']
)
FAILED_LOGINS = Counter(
    'failed_logins_total',
    'Total failed login attempts',
    ['reason']
)
REQUEST_DURATION = Histogram(
    'iam_request_duration_seconds',
    'Request duration in seconds',
    ['method', 'endpoint']
)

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

@app.route('/login', methods=['POST'])
def login():
    """
    Вход пользователя и получение JWT токена
    
    Запрос:
    {
        "username": "admin",
        "password": "admin123"
    }
    """
    start_time = time.time()
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        
        # Валидация входных данных
        if not username or not password:
            FAILED_LOGINS.labels(reason='missing_credentials').inc()
            AUTH_ATTEMPTS.labels(status='failed').inc()
            logger.warning("Login attempt with missing credentials")
            return jsonify({'error': 'Missing credentials'}), 400
        
        # Проверка пользователя
        if username not in USERS_DB:
            FAILED_LOGINS.labels(reason='user_not_found').inc()
            AUTH_ATTEMPTS.labels(status='failed').inc()
            logger.warning(f"Login attempt for non-existent user: {username}")
            return jsonify({'error': 'Invalid credentials'}), 401
        
        user = USERS_DB[username]
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        
        # Проверка пароля
        if password_hash != user['password_hash']:
            FAILED_LOGINS.labels(reason='invalid_password').inc()
            AUTH_ATTEMPTS.labels(status='failed').inc()
            logger.warning(f"Failed login attempt for user: {username}")
            return jsonify({'error': 'Invalid credentials'}), 401
        
        # Проверка активности пользователя
        if not user['active']:
            FAILED_LOGINS.labels(reason='user_inactive').inc()
            AUTH_ATTEMPTS.labels(status='failed').inc()
            logger.warning(f"Login attempt for inactive user: {username}")
            return jsonify({'error': 'User account is inactive'}), 403
        
        # Генерация JWT токена
        payload = {
            'user': username,
            'role': user['role'],
            'iat': datetime.utcnow(),
            'exp': datetime.utcnow() + timedelta(hours=24)
        }
        
        token = jwt.encode(payload, SECRET_KEY, algorithm='HS256')
        
        AUTH_ATTEMPTS.labels(status='success').inc()
        logger.info(f"Successful login for user: {username}")
        
        REQUEST_DURATION.labels(method='POST', endpoint='/login').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'success': True,
            'token': token,
            'user': username,
            'role': user['role']
        }), 200
    
    except Exception as e:
        logger.error(f"Login error: {str(e)}")
        AUTH_ATTEMPTS.labels(status='error').inc()
        REQUEST_DURATION.labels(method='POST', endpoint='/login').observe(
            time.time() - start_time
        )
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/validate', methods=['GET'])
def validate_token():
    """
    Валидация JWT токена
    
    Заголовок: Authorization: Bearer <token>
    """
    start_time = time.time()
    try:
        token = request.headers.get('Authorization')
        
        if not token:
            TOKEN_VALIDATIONS.labels(result='no_token').inc()
            logger.warning("Validation request without token")
            REQUEST_DURATION.labels(method='GET', endpoint='/validate').observe(
                time.time() - start_time
            )
            return jsonify({'error': 'Missing token'}), 401
        
        # Извлечение токена из "Bearer <token>"
        token = token.split(' ')[1] if ' ' in token else token
        
        # Валидация токена
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            TOKEN_VALIDATIONS.labels(result='valid').inc()
            logger.info(f"Token validated for user: {payload['user']}")
            
            REQUEST_DURATION.labels(method='GET', endpoint='/validate').observe(
                time.time() - start_time
            )
            
            return jsonify({
                'valid': True,
                'user': payload['user'],
                'role': payload['role']
            }), 200
        
        except jwt.ExpiredSignatureError:
            TOKEN_VALIDATIONS.labels(result='expired').inc()
            logger.warning("Attempt to use expired token")
            REQUEST_DURATION.labels(method='GET', endpoint='/validate').observe(
                time.time() - start_time
            )
            return jsonify({'error': 'Token expired'}), 401
        
        except jwt.InvalidTokenError:
            TOKEN_VALIDATIONS.labels(result='invalid').inc()
            logger.warning("Invalid token format")
            REQUEST_DURATION.labels(method='GET', endpoint='/validate').observe(
                time.time() - start_time
            )
            return jsonify({'error': 'Invalid token'}), 401
    
    except Exception as e:
        logger.error(f"Token validation error: {str(e)}")
        TOKEN_VALIDATIONS.labels(result='error').inc()
        REQUEST_DURATION.labels(method='GET', endpoint='/validate').observe(
            time.time() - start_time
        )
        return jsonify({'error': 'Validation error'}), 500

@app.route('/users', methods=['GET'])
def get_users():
    """Получить список активных пользователей"""
    start_time = time.time()
    try:
        active_users = [username for username, user in USERS_DB.items() if user['active']]
        REQUEST_DURATION.labels(method='GET', endpoint='/users').observe(
            time.time() - start_time
        )
        return jsonify({
            'users': active_users,
            'total': len(active_users)
        }), 200
    except Exception as e:
        logger.error(f"Error retrieving users: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    PORT = int(os.getenv('PORT', 5002))
    DEBUG = os.getenv('DEBUG', 'False') == 'True'
    logger.info(f"Starting Identity & Access Service on port {PORT}")
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
