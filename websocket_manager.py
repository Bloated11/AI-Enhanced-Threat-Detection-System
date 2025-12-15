import json
import threading
from datetime import datetime
from collections import deque
from flask_socketio import SocketIO, emit, join_room, leave_room
import logging

logger = logging.getLogger(__name__)

class WebSocketManager:
    def __init__(self):
        self.socketio = None
        self.connected_clients = {}
        self.alert_history = deque(maxlen=1000)
        self.traffic_history = deque(maxlen=500)
        self.stats_snapshot = {}
        self.lock = threading.Lock()
    
    def init_app(self, app):
        self.socketio = SocketIO(app, cors_allowed_origins="*")
        
        @self.socketio.on('connect')
        def handle_connect():
            logger.info(f"Client connected: {request.sid}")
            self.connected_clients[request.sid] = {
                'connected_at': datetime.now(),
                'subscriptions': set()
            }
            emit('connection_response', {'data': 'Connected to threat detection system'})
        
        @self.socketio.on('disconnect')
        def handle_disconnect():
            if request.sid in self.connected_clients:
                logger.info(f"Client disconnected: {request.sid}")
                del self.connected_clients[request.sid]
        
        @self.socketio.on('subscribe')
        def handle_subscribe(data):
            channel = data.get('channel', 'all')
            if request.sid in self.connected_clients:
                self.connected_clients[request.sid]['subscriptions'].add(channel)
                logger.debug(f"Client {request.sid} subscribed to {channel}")
        
        return self.socketio
    
    def broadcast_alert(self, alert):
        with self.lock:
            alert_dict = alert if isinstance(alert, dict) else alert.to_dict()
            self.alert_history.append(alert_dict)
            
            for client_id, client_info in self.connected_clients.items():
                if 'alerts' in client_info['subscriptions'] or 'all' in client_info['subscriptions']:
                    self.socketio.emit('new_alert', alert_dict, room=client_id)
    
    def broadcast_traffic(self, traffic):
        with self.lock:
            self.traffic_history.append(traffic)
            
            for client_id, client_info in self.connected_clients.items():
                if 'traffic' in client_info['subscriptions'] or 'all' in client_info['subscriptions']:
                    self.socketio.emit('new_traffic', traffic, room=client_id)
    
    def broadcast_statistics(self, stats):
        with self.lock:
            self.stats_snapshot = stats
            
            for client_id, client_info in self.connected_clients.items():
                if 'stats' in client_info['subscriptions'] or 'all' in client_info['subscriptions']:
                    self.socketio.emit('stats_update', stats, room=client_id)
    
    def broadcast_threat_level(self, threat_level):
        with self.lock:
            for client_id, client_info in self.connected_clients.items():
                if 'threat_level' in client_info['subscriptions'] or 'all' in client_info['subscriptions']:
                    self.socketio.emit('threat_level_update', {'level': threat_level}, room=client_id)
    
    def get_alert_history(self, limit=100):
        with self.lock:
            return list(self.alert_history)[-limit:]
    
    def get_traffic_history(self, limit=50):
        with self.lock:
            return list(self.traffic_history)[-limit:]
    
    def get_connected_clients_count(self):
        return len(self.connected_clients)

ws_manager = WebSocketManager()
