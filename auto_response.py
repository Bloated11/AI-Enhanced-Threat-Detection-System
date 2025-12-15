import logging
import json
from datetime import datetime, timedelta
from pathlib import Path
from config import get_config

logger = logging.getLogger(__name__)
config = get_config()

class BlockedIP:
    def __init__(self, ip_address, reason, severity, blocked_at=None, expires_at=None):
        self.ip = ip_address
        self.reason = reason
        self.severity = severity
        self.blocked_at = blocked_at or datetime.now()
        self.expires_at = expires_at or (datetime.now() + timedelta(hours=24))
        self.active = True
        self.notes = []
    
    def to_dict(self):
        return {
            'ip': self.ip,
            'reason': self.reason,
            'severity': self.severity,
            'blocked_at': self.blocked_at.isoformat(),
            'expires_at': self.expires_at.isoformat(),
            'active': self.active,
            'notes': self.notes
        }

class AutoResponseEngine:
    def __init__(self):
        self.blocked_ips = {}
        self.whitelist = set(config.IP_WHITELIST or [])
        self.blocked_ips_file = config.BASE_DIR / 'blocked_ips.json'
        self.auto_block_enabled = config.AUTO_BLOCK_ENABLED
        self.auto_block_threshold = config.AUTO_BLOCK_THRESHOLD
        self.load_blocked_ips()
    
    def load_blocked_ips(self):
        if self.blocked_ips_file.exists():
            try:
                with open(self.blocked_ips_file, 'r') as f:
                    data = json.load(f)
                    for ip, info in data.items():
                        blocked_ip = BlockedIP(
                            ip,
                            info.get('reason', ''),
                            info.get('severity', ''),
                            datetime.fromisoformat(info['blocked_at']),
                            datetime.fromisoformat(info['expires_at'])
                        )
                        self.blocked_ips[ip] = blocked_ip
                logger.info(f"Loaded {len(self.blocked_ips)} blocked IPs")
            except Exception as e:
                logger.error(f"Error loading blocked IPs: {e}")
    
    def save_blocked_ips(self):
        try:
            data = {ip: info.to_dict() for ip, info in self.blocked_ips.items()}
            with open(self.blocked_ips_file, 'w') as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Error saving blocked IPs: {e}")
    
    def should_block_ip(self, ip_address, anomaly_score, behavioral_score=0):
        if ip_address in self.whitelist:
            return False
        
        if not self.auto_block_enabled:
            return False
        
        combined_score = (anomaly_score + behavioral_score) / 2
        return combined_score >= self.auto_block_threshold
    
    def block_ip(self, ip_address, reason, severity, duration_hours=24):
        if ip_address in self.whitelist:
            logger.warning(f"Cannot block whitelisted IP: {ip_address}")
            return False
        
        if ip_address in self.blocked_ips:
            logger.info(f"IP {ip_address} already blocked")
            return False
        
        expires_at = datetime.now() + timedelta(hours=duration_hours)
        blocked_ip = BlockedIP(ip_address, reason, severity, expires_at=expires_at)
        self.blocked_ips[ip_address] = blocked_ip
        
        logger.warning(f"Blocked IP {ip_address}: {reason} (severity: {severity})")
        self.save_blocked_ips()
        
        return True
    
    def unblock_ip(self, ip_address, reason=''):
        if ip_address in self.blocked_ips:
            blocked_ip = self.blocked_ips[ip_address]
            blocked_ip.active = False
            if reason:
                blocked_ip.notes.append({
                    'timestamp': datetime.now().isoformat(),
                    'action': 'unblocked',
                    'reason': reason
                })
            logger.info(f"Unblocked IP {ip_address}")
            self.save_blocked_ips()
            return True
        return False
    
    def is_ip_blocked(self, ip_address):
        if ip_address in self.whitelist:
            return False
        
        if ip_address not in self.blocked_ips:
            return False
        
        blocked_ip = self.blocked_ips[ip_address]
        
        if datetime.now() > blocked_ip.expires_at:
            blocked_ip.active = False
            logger.info(f"Block for IP {ip_address} expired")
            return False
        
        return blocked_ip.active
    
    def get_blocked_ips(self):
        active_blocks = {
            ip: info for ip, info in self.blocked_ips.items()
            if info.active and datetime.now() <= info.expires_at
        }
        return active_blocks
    
    def get_blocked_ip_info(self, ip_address):
        if ip_address in self.blocked_ips:
            return self.blocked_ips[ip_address].to_dict()
        return None
    
    def cleanup_expired_blocks(self):
        expired_ips = [
            ip for ip, blocked_ip in self.blocked_ips.items()
            if datetime.now() > blocked_ip.expires_at
        ]
        
        for ip in expired_ips:
            self.blocked_ips[ip].active = False
        
        if expired_ips:
            logger.info(f"Marked {len(expired_ips)} blocks as expired")
            self.save_blocked_ips()
        
        return len(expired_ips)
    
    def add_whitelist_ip(self, ip_address):
        self.whitelist.add(ip_address)
        if ip_address in self.blocked_ips:
            self.unblock_ip(ip_address, 'Added to whitelist')
        logger.info(f"Added {ip_address} to whitelist")
    
    def remove_whitelist_ip(self, ip_address):
        self.whitelist.discard(ip_address)
        logger.info(f"Removed {ip_address} from whitelist")
    
    def get_whitelist(self):
        return list(self.whitelist)

class IncidentResponseAction:
    def __init__(self, action_type, target, parameters=None):
        self.id = datetime.now().timestamp()
        self.action_type = action_type
        self.target = target
        self.parameters = parameters or {}
        self.executed = False
        self.result = None
        self.created_at = datetime.now()
    
    def to_dict(self):
        return {
            'id': self.id,
            'action_type': self.action_type,
            'target': self.target,
            'parameters': self.parameters,
            'executed': self.executed,
            'result': self.result,
            'created_at': self.created_at.isoformat()
        }

class IncidentResponseManager:
    def __init__(self, auto_response_engine):
        self.response_engine = auto_response_engine
        self.pending_actions = []
        self.executed_actions = []
    
    def create_blocking_response(self, incident):
        actions = []
        
        for src_ip in incident.src_ips:
            if not self.response_engine.is_ip_blocked(src_ip):
                action = IncidentResponseAction(
                    'block_ip',
                    src_ip,
                    {'severity': incident.severity, 'incident_id': incident.id}
                )
                actions.append(action)
                self.pending_actions.append(action)
        
        return actions
    
    def execute_pending_actions(self):
        successful = 0
        failed = 0
        
        for action in list(self.pending_actions):
            try:
                if action.action_type == 'block_ip':
                    duration = {'LOW': 1, 'MEDIUM': 6, 'HIGH': 24, 'CRITICAL': 72}.get(
                        action.parameters.get('severity', 'MEDIUM'),
                        24
                    )
                    result = self.response_engine.block_ip(
                        action.target,
                        f"Auto-blocked for incident {action.parameters.get('incident_id')}",
                        action.parameters.get('severity', 'MEDIUM'),
                        duration_hours=duration
                    )
                    
                    action.executed = True
                    action.result = 'success' if result else 'already_blocked'
                    successful += 1
                
                self.pending_actions.remove(action)
                self.executed_actions.append(action)
            
            except Exception as e:
                logger.error(f"Error executing action {action.id}: {e}")
                action.result = f'error: {str(e)}'
                failed += 1
        
        logger.info(f"Executed {successful} actions, {failed} failed")
        return {'successful': successful, 'failed': failed}
    
    def get_pending_actions(self):
        return [action.to_dict() for action in self.pending_actions]
    
    def get_executed_actions(self, limit=100):
        return [action.to_dict() for action in self.executed_actions[-limit:]]
