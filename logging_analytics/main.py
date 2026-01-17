"""
Logging & Analytics Service
- Сбор логов событий безопасности
- Анализ попыток атак
- Хранение и отчетность
"""

from flask import Flask, request, jsonify
import os
import logging
from datetime import datetime
from prometheus_client import Counter, Gauge, Histogram, generate_latest
import time
from collections import deque

app = Flask(__name__)

# Конфигурация
SERVICE_NAME = "logging-analytics"
MAX_LOGS = int(os.getenv('MAX_LOGS', 10000))

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# In-memory лог хранилище (в production - Elasticsearch, Loki и т.д.)
EVENTS_LOG = deque(maxlen=MAX_LOGS)
SECURITY_EVENTS_LOG = deque(maxlen=MAX_LOGS)

# Prometheus метрики
EVENTS_TOTAL = Counter(
    'events_total',
    'Total events logged',
    ['event_type']
)
SECURITY_EVENTS = Counter(
    'security_events_total',
    'Total security events',
    ['event_type']
)
UNAUTHORIZED_ATTEMPTS = Gauge(
    'unauthorized_attempts_count',
    'Current count of unauthorized attempts'
)
POLICIES_CREATED = Gauge(
    'policies_created_count',
    'Total policies created'
)
REQUEST_DURATION = Histogram(
    'logging_request_duration_seconds',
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
        'stored_events': len(EVENTS_LOG),
        'timestamp': datetime.utcnow().isoformat()
    }), 200

@app.route('/metrics', methods=['GET'])
def metrics():
    """Prometheus metrics endpoint"""
    return generate_latest()

@app.route('/events', methods=['POST'])
def log_event():
    """
    Логирование события
    
    Запрос:
    {
        "event_type": "POLICY_CREATED",
        "policy_id": 1,
        "details": "..."
    }
    """
    start_time = time.time()
    try:
        event_data = request.get_json()
        
        # Добавление временной метки
        event = {
            'timestamp': datetime.utcnow().isoformat(),
            **event_data
        }
        
        EVENTS_LOG.append(event)
        event_type = event.get('event_type', 'UNKNOWN')
        EVENTS_TOTAL.labels(event_type=event_type).inc()
        
        # Отслеживание событий безопасности
        if 'SECURITY' in event_type or 'VIOLATION' in event_type or 'UNAUTHORIZED' in event_type:
            SECURITY_EVENTS_LOG.append(event)
            SECURITY_EVENTS.labels(event_type=event_type).inc()
            logger.warning(f"🔒 SECURITY EVENT: {event_type}")
        
        # Обновление специфичных метрик
        if event_type == 'UNAUTHORIZED_ACCESS':
            UNAUTHORIZED_ATTEMPTS.inc()
        elif event_type == 'POLICY_CREATED':
            POLICIES_CREATED.inc()
        
        logger.info(f"Event logged: {event_type}")
        REQUEST_DURATION.labels(method='POST', endpoint='/events').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'success': True,
            'message': 'Event logged successfully'
        }), 201
    
    except Exception as e:
        logger.error(f"Error logging event: {str(e)}")
        REQUEST_DURATION.labels(method='POST', endpoint='/events').observe(
            time.time() - start_time
        )
        return jsonify({'error': str(e)}), 500

@app.route('/events', methods=['GET'])
def get_events():
    """Получить все логированные события"""
    start_time = time.time()
    try:
        limit = request.args.get('limit', 100, type=int)
        event_type = request.args.get('type', None)
        
        events = list(EVENTS_LOG)
        
        # Фильтрация по типу события
        if event_type:
            events = [e for e in events if e.get('event_type') == event_type]
        
        # Ограничение по количеству
        events = events[-limit:]
        
        REQUEST_DURATION.labels(method='GET', endpoint='/events').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'events': events,
            'total': len(events),
            'limit': limit
        }), 200
    
    except Exception as e:
        logger.error(f"Error retrieving events: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/security-events', methods=['GET'])
def get_security_events():
    """Получить события безопасности"""
    start_time = time.time()
    try:
        limit = request.args.get('limit', 50, type=int)
        security_events = list(SECURITY_EVENTS_LOG)[-limit:]
        
        REQUEST_DURATION.labels(method='GET', endpoint='/security-events').observe(
            time.time() - start_time
        )
        
        return jsonify({
            'security_events': security_events,
            'total': len(security_events)
        }), 200
    
    except Exception as e:
        logger.error(f"Error retrieving security events: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/analytics', methods=['GET'])
def get_analytics():
    """Получить аналитику событий"""
    start_time = time.time()
    try:
        events = list(EVENTS_LOG)
        
        # Подсчет типов событий
        event_counts = {}
        for event in events:
            event_type = event.get('event_type', 'UNKNOWN')
            event_counts[event_type] = event_counts.get(event_type, 0) + 1
        
        # Подсчет событий безопасности
        security_events = list(SECURITY_EVENTS_LOG)
        security_count = len(security_events)
        
        analytics = {
            'total_events': len(events),
            'security_events': security_count,
            'event_breakdown': event_counts,
            'unauthorized_attempts': int(UNAUTHORIZED_ATTEMPTS._value.get()),
            'policies_created': int(POLICIES_CREATED._value.get())
        }
        
        REQUEST_DURATION.labels(method='GET', endpoint='/analytics').observe(
            time.time() - start_time
        )
        
        return jsonify(analytics), 200
    
    except Exception as e:
        logger.error(f"Error getting analytics: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/clear', methods=['DELETE'])
def clear_logs():
    """Очистить логи (тестирование)"""
    try:
        EVENTS_LOG.clear()
        SECURITY_EVENTS_LOG.clear()
        logger.info("Logs cleared")
        return jsonify({'success': True, 'message': 'Logs cleared'}), 200
    except Exception as e:
        logger.error(f"Error clearing logs: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    PORT = int(os.getenv('PORT', 5003))
    DEBUG = os.getenv('DEBUG', 'False') == 'True'
    logger.info(f"Starting Logging & Analytics Service on port {PORT}")
    app.run(host='0.0.0.0', port=PORT, debug=DEBUG)
