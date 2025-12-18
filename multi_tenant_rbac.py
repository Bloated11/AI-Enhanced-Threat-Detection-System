import hashlib
from datetime import datetime
from typing import List, Dict, Set, Optional
from enum import Enum
from dataclasses import dataclass

class Permission(Enum):
    CREATE_CASE = "create_case"
    VIEW_CASE = "view_case"
    UPDATE_CASE = "update_case"
    DELETE_CASE = "delete_case"
    CREATE_RULE = "create_rule"
    VIEW_RULES = "view_rules"
    EXECUTE_HUNT = "execute_hunt"
    VIEW_ALERTS = "view_alerts"
    MANAGE_USERS = "manage_users"
    VIEW_REPORTS = "view_reports"
    EXECUTE_PLAYBOOK = "execute_playbook"
    MANAGE_DECEPTION = "manage_deception"
    VIEW_THREAT_INTEL = "view_threat_intel"
    ADMIN = "admin"

class Role(Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    HUNTER = "threat_hunter"
    RESPONDER = "incident_responder"
    VIEWER = "viewer"

@dataclass
class Organization:
    org_id: str
    name: str
    created_at: str
    max_users: int = 50
    status: str = "active"
    region: str = "global"

class MultiTenantRBAC:
    def __init__(self):
        self.organizations: Dict[str, Organization] = {}
        self.org_users: Dict[str, Set[str]] = {}
        self.user_roles: Dict[str, Dict[str, Role]] = {}
        self.role_permissions: Dict[Role, Set[Permission]] = self._initialize_role_permissions()
        self.custom_permissions: Dict[str, Dict[str, Set[Permission]]] = {}
        self.org_isolation_enabled = True
    
    def _initialize_role_permissions(self) -> Dict[Role, Set[Permission]]:
        return {
            Role.ADMIN: {
                Permission.CREATE_CASE, Permission.VIEW_CASE, Permission.UPDATE_CASE, Permission.DELETE_CASE,
                Permission.CREATE_RULE, Permission.VIEW_RULES, Permission.EXECUTE_HUNT, Permission.VIEW_ALERTS,
                Permission.MANAGE_USERS, Permission.VIEW_REPORTS, Permission.EXECUTE_PLAYBOOK,
                Permission.MANAGE_DECEPTION, Permission.VIEW_THREAT_INTEL, Permission.ADMIN
            },
            Role.ANALYST: {
                Permission.CREATE_CASE, Permission.VIEW_CASE, Permission.UPDATE_CASE,
                Permission.VIEW_RULES, Permission.VIEW_ALERTS, Permission.VIEW_REPORTS,
                Permission.VIEW_THREAT_INTEL
            },
            Role.HUNTER: {
                Permission.EXECUTE_HUNT, Permission.VIEW_ALERTS, Permission.VIEW_RULES,
                Permission.VIEW_REPORTS, Permission.VIEW_THREAT_INTEL
            },
            Role.RESPONDER: {
                Permission.VIEW_CASE, Permission.UPDATE_CASE, Permission.VIEW_ALERTS,
                Permission.EXECUTE_PLAYBOOK, Permission.VIEW_REPORTS
            },
            Role.VIEWER: {
                Permission.VIEW_ALERTS, Permission.VIEW_REPORTS
            }
        }
    
    def create_organization(self, name: str, max_users: int = 50, region: str = "global") -> Organization:
        org_id = hashlib.sha256(f"{name}{datetime.now()}".encode()).hexdigest()[:16]
        org = Organization(
            org_id=org_id,
            name=name,
            created_at=datetime.now().isoformat(),
            max_users=max_users,
            region=region
        )
        
        self.organizations[org_id] = org
        self.org_users[org_id] = set()
        self.custom_permissions[org_id] = {}
        
        return org
    
    def add_user_to_organization(self, org_id: str, user_id: str, role: Role) -> bool:
        if org_id not in self.organizations:
            return False
        
        if len(self.org_users[org_id]) >= self.organizations[org_id].max_users:
            return False
        
        self.org_users[org_id].add(user_id)
        
        if user_id not in self.user_roles:
            self.user_roles[user_id] = {}
        
        self.user_roles[user_id][org_id] = role
        return True
    
    def remove_user_from_organization(self, org_id: str, user_id: str) -> bool:
        if org_id in self.org_users and user_id in self.org_users[org_id]:
            self.org_users[org_id].remove(user_id)
            if user_id in self.user_roles and org_id in self.user_roles[user_id]:
                del self.user_roles[user_id][org_id]
            return True
        return False
    
    def assign_role(self, org_id: str, user_id: str, role: Role) -> bool:
        if org_id not in self.org_users or user_id not in self.org_users[org_id]:
            return False
        
        self.user_roles[user_id][org_id] = role
        return True
    
    def grant_custom_permission(self, org_id: str, user_id: str, permission: Permission) -> bool:
        if org_id not in self.custom_permissions:
            self.custom_permissions[org_id] = {}
        
        if user_id not in self.custom_permissions[org_id]:
            self.custom_permissions[org_id][user_id] = set()
        
        self.custom_permissions[org_id][user_id].add(permission)
        return True
    
    def revoke_custom_permission(self, org_id: str, user_id: str, permission: Permission) -> bool:
        if org_id in self.custom_permissions and user_id in self.custom_permissions[org_id]:
            self.custom_permissions[org_id][user_id].discard(permission)
            return True
        return False
    
    def has_permission(self, org_id: str, user_id: str, permission: Permission) -> bool:
        if not self.org_isolation_enabled:
            return True
        
        if org_id not in self.org_users or user_id not in self.org_users[org_id]:
            return False
        
        role = self.user_roles.get(user_id, {}).get(org_id)
        if not role:
            return False
        
        if permission in self.role_permissions.get(role, set()):
            return True
        
        custom_perms = self.custom_permissions.get(org_id, {}).get(user_id, set())
        if permission in custom_perms:
            return True
        
        return False
    
    def can_access_resource(self, org_id: str, user_id: str, resource_org_id: str) -> bool:
        if not self.org_isolation_enabled:
            return True
        
        if org_id != resource_org_id:
            return False
        
        return user_id in self.org_users.get(org_id, set())
    
    def get_user_permissions(self, org_id: str, user_id: str) -> Set[Permission]:
        permissions = set()
        
        role = self.user_roles.get(user_id, {}).get(org_id)
        if role:
            permissions.update(self.role_permissions.get(role, set()))
        
        custom = self.custom_permissions.get(org_id, {}).get(user_id, set())
        permissions.update(custom)
        
        return permissions
    
    def get_organization_users(self, org_id: str) -> List[Dict]:
        users = []
        
        for user_id in self.org_users.get(org_id, set()):
            role = self.user_roles.get(user_id, {}).get(org_id)
            permissions = self.get_user_permissions(org_id, user_id)
            
            users.append({
                'user_id': user_id,
                'role': role.value if role else None,
                'permissions': [p.value for p in permissions]
            })
        
        return users
    
    def get_organization_info(self, org_id: str) -> Optional[Dict]:
        org = self.organizations.get(org_id)
        if not org:
            return None
        
        return {
            'org_id': org.org_id,
            'name': org.name,
            'created_at': org.created_at,
            'status': org.status,
            'region': org.region,
            'user_count': len(self.org_users.get(org_id, set())),
            'max_users': org.max_users
        }

class DataIsolationManager:
    def __init__(self):
        self.org_data_boundaries: Dict[str, Dict] = {}
    
    def set_data_boundary(self, org_id: str, boundary: Dict) -> bool:
        self.org_data_boundaries[org_id] = {
            'created_at': datetime.now().isoformat(),
            'policies': boundary.get('policies', []),
            'data_retention_days': boundary.get('data_retention_days', 90),
            'encryption_enabled': boundary.get('encryption_enabled', True)
        }
        return True
    
    def filter_data_by_org(self, org_id: str, data: List[Dict]) -> List[Dict]:
        boundary = self.org_data_boundaries.get(org_id, {})
        policies = boundary.get('policies', [])
        
        filtered_data = []
        
        for item in data:
            if self._matches_policies(item, policies):
                filtered_data.append(item)
        
        return filtered_data
    
    def _matches_policies(self, item: Dict, policies: List[Dict]) -> bool:
        if not policies:
            return True
        
        for policy in policies:
            field = policy.get('field')
            value = policy.get('value')
            operator = policy.get('operator', '==')
            
            item_value = item.get(field)
            
            if operator == '==' and item_value == value:
                return True
            elif operator == '!=' and item_value != value:
                return True
            elif operator == 'contains' and value in str(item_value):
                return True
        
        return False

class TenantAuditLogger:
    def __init__(self):
        self.audit_logs: List[Dict] = []
    
    def log_action(self, org_id: str, user_id: str, action: str, resource_id: str, details: Dict = None) -> Dict:
        log_entry = {
            'log_id': hashlib.sha256(f"{org_id}{user_id}{action}{datetime.now()}".encode()).hexdigest()[:16],
            'org_id': org_id,
            'user_id': user_id,
            'action': action,
            'resource_id': resource_id,
            'timestamp': datetime.now().isoformat(),
            'details': details or {}
        }
        
        self.audit_logs.append(log_entry)
        return log_entry
    
    def get_org_audit_logs(self, org_id: str, limit: int = 100) -> List[Dict]:
        logs = [log for log in self.audit_logs if log['org_id'] == org_id]
        return logs[-limit:]
    
    def get_user_audit_logs(self, org_id: str, user_id: str, limit: int = 50) -> List[Dict]:
        logs = [log for log in self.audit_logs if log['org_id'] == org_id and log['user_id'] == user_id]
        return logs[-limit:]
    
    def search_audit_logs(self, org_id: str, action: str = None, resource_id: str = None) -> List[Dict]:
        logs = [log for log in self.audit_logs if log['org_id'] == org_id]
        
        if action:
            logs = [log for log in logs if log['action'] == action]
        
        if resource_id:
            logs = [log for log in logs if log['resource_id'] == resource_id]
        
        return logs
