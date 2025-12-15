import logging
import hashlib
import secrets
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, Optional, List
import jwt

logger = logging.getLogger(__name__)


class UserRole(Enum):
    """User role definitions with permission levels"""
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    RESPONSE_TEAM = "response_team"
    GUEST = "guest"


class Permission(Enum):
    """Permission definitions"""
    VIEW_ALERTS = "view_alerts"
    VIEW_INCIDENTS = "view_incidents"
    VIEW_ANALYTICS = "view_analytics"
    MANAGE_ALERTS = "manage_alerts"
    RESPOND_TO_THREATS = "respond_to_threats"
    BLOCK_IPS = "block_ips"
    MANAGE_RULES = "manage_rules"
    MANAGE_USERS = "manage_users"
    EXPORT_DATA = "export_data"
    CONFIGURE_SYSTEM = "configure_system"
    VIEW_AUDIT_LOG = "view_audit_log"


class RolePermissionMatrix:
    """Maps roles to permissions"""

    PERMISSIONS = {
        UserRole.ADMIN: [
            Permission.VIEW_ALERTS,
            Permission.VIEW_INCIDENTS,
            Permission.VIEW_ANALYTICS,
            Permission.MANAGE_ALERTS,
            Permission.RESPOND_TO_THREATS,
            Permission.BLOCK_IPS,
            Permission.MANAGE_RULES,
            Permission.MANAGE_USERS,
            Permission.EXPORT_DATA,
            Permission.CONFIGURE_SYSTEM,
            Permission.VIEW_AUDIT_LOG
        ],
        UserRole.ANALYST: [
            Permission.VIEW_ALERTS,
            Permission.VIEW_INCIDENTS,
            Permission.VIEW_ANALYTICS,
            Permission.MANAGE_ALERTS,
            Permission.RESPOND_TO_THREATS,
            Permission.EXPORT_DATA,
            Permission.VIEW_AUDIT_LOG
        ],
        UserRole.RESPONSE_TEAM: [
            Permission.VIEW_ALERTS,
            Permission.VIEW_INCIDENTS,
            Permission.RESPOND_TO_THREATS,
            Permission.BLOCK_IPS,
            Permission.VIEW_AUDIT_LOG
        ],
        UserRole.VIEWER: [
            Permission.VIEW_ALERTS,
            Permission.VIEW_INCIDENTS,
            Permission.VIEW_ANALYTICS
        ],
        UserRole.GUEST: [
            Permission.VIEW_ALERTS
        ]
    }

    @classmethod
    def get_permissions(cls, role: UserRole) -> List[Permission]:
        """Get all permissions for a role"""
        return cls.PERMISSIONS.get(role, [])

    @classmethod
    def has_permission(cls, role: UserRole, permission: Permission) -> bool:
        """Check if role has specific permission"""
        return permission in cls.get_permissions(role)


class User:
    """User account representation"""

    def __init__(self, user_id: str, username: str, email: str, role: UserRole, 
                 password_hash: str, created_at: datetime = None, last_login: datetime = None):
        self.user_id = user_id
        self.username = username
        self.email = email
        self.role = role
        self.password_hash = password_hash
        self.created_at = created_at or datetime.now()
        self.last_login = last_login
        self.is_active = True
        self.is_locked = False
        self.login_attempts = 0
        self.last_password_change = datetime.now()

    def to_dict(self, include_sensitive: bool = False) -> Dict:
        """Convert user to dictionary"""
        user_dict = {
            "user_id": self.user_id,
            "username": self.username,
            "email": self.email,
            "role": self.role.value,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
            "last_login": self.last_login.isoformat() if self.last_login else None
        }
        if include_sensitive:
            user_dict["password_hash"] = self.password_hash
            user_dict["is_locked"] = self.is_locked
        return user_dict

    @staticmethod
    def hash_password(password: str, salt: Optional[str] = None) -> tuple:
        """Hash password with salt"""
        if salt is None:
            salt = secrets.token_hex(16)
        
        hash_obj = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            100000
        )
        password_hash = salt + ':' + hash_obj.hex()
        return password_hash, salt

    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        """Verify password against hash"""
        try:
            salt = password_hash.split(':')[0]
            hashed, _ = User.hash_password(password, salt)
            return hashed == password_hash
        except Exception as e:
            logger.error(f"Error verifying password: {e}")
            return False


class AuthenticationManager:
    """Manages user authentication and JWT tokens"""

    def __init__(self, jwt_secret: str, jwt_expiration_hours: int = 24):
        self.jwt_secret = jwt_secret
        self.jwt_expiration_hours = jwt_expiration_hours
        self.users = {}
        self.sessions = {}
        self.blacklisted_tokens = set()
        self.audit_log = []

    def create_user(self, username: str, email: str, password: str, role: UserRole) -> Optional[User]:
        """Create new user"""
        if username in self.users:
            logger.warning(f"User {username} already exists")
            return None

        user_id = secrets.token_hex(8)
        password_hash, _ = User.hash_password(password)

        user = User(user_id, username, email, role, password_hash)
        self.users[username] = user

        self._log_audit("user_created", f"User {username} created with role {role.value}")
        logger.info(f"User created: {username}")

        return user

    def authenticate(self, username: str, password: str) -> Optional[str]:
        """Authenticate user and return JWT token"""
        if username not in self.users:
            self._log_audit("auth_failed", f"Authentication failed: user {username} not found")
            logger.warning(f"Authentication failed: user {username} not found")
            return None

        user = self.users[username]

        if user.is_locked:
            self._log_audit("auth_failed", f"Authentication failed: user {username} locked")
            logger.warning(f"Authentication failed: user {username} is locked")
            return None

        if not User.verify_password(password, user.password_hash):
            user.login_attempts += 1
            
            if user.login_attempts >= 5:
                user.is_locked = True
                self._log_audit("user_locked", f"User {username} locked after {user.login_attempts} failed attempts")
                logger.warning(f"User {username} locked after too many failed login attempts")
            
            self._log_audit("auth_failed", f"Invalid password for user {username}")
            return None

        user.login_attempts = 0
        user.last_login = datetime.now()

        token = self._generate_token(user)
        self.sessions[token] = {
            "user_id": user.user_id,
            "username": user.username,
            "created_at": datetime.now(),
            "expires_at": datetime.now() + timedelta(hours=self.jwt_expiration_hours)
        }

        self._log_audit("auth_success", f"User {username} authenticated")
        logger.info(f"User {username} authenticated successfully")

        return token

    def verify_token(self, token: str) -> Optional[Dict]:
        """Verify JWT token and return payload"""
        if token in self.blacklisted_tokens:
            return None

        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=["HS256"])
            return payload
        except jwt.ExpiredSignatureError:
            logger.warning("Token expired")
            return None
        except jwt.InvalidTokenError:
            logger.warning("Invalid token")
            return None

    def _generate_token(self, user: User) -> str:
        """Generate JWT token for user"""
        payload = {
            "user_id": user.user_id,
            "username": user.username,
            "role": user.role.value,
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + timedelta(hours=self.jwt_expiration_hours)
        }

        token = jwt.encode(payload, self.jwt_secret, algorithm="HS256")
        return token

    def logout(self, token: str):
        """Logout user by blacklisting token"""
        self.blacklisted_tokens.add(token)
        if token in self.sessions:
            self._log_audit("logout", f"User {self.sessions[token]['username']} logged out")
            del self.sessions[token]

    def change_password(self, username: str, old_password: str, new_password: str) -> bool:
        """Change user password"""
        if username not in self.users:
            return False

        user = self.users[username]

        if not User.verify_password(old_password, user.password_hash):
            self._log_audit("password_change_failed", f"Failed password change for {username}: incorrect old password")
            return False

        password_hash, _ = User.hash_password(new_password)
        user.password_hash = password_hash
        user.last_password_change = datetime.now()

        self._log_audit("password_changed", f"Password changed for {username}")
        logger.info(f"Password changed for user {username}")

        return True

    def get_user(self, username: str) -> Optional[User]:
        """Get user by username"""
        return self.users.get(username)

    def list_users(self) -> List[Dict]:
        """List all users"""
        return [user.to_dict() for user in self.users.values()]

    def update_user_role(self, username: str, new_role: UserRole) -> bool:
        """Update user role"""
        if username not in self.users:
            return False

        old_role = self.users[username].role
        self.users[username].role = new_role
        self._log_audit("role_changed", f"User {username} role changed from {old_role.value} to {new_role.value}")
        logger.info(f"User {username} role changed to {new_role.value}")

        return True

    def delete_user(self, username: str) -> bool:
        """Delete user account"""
        if username not in self.users:
            return False

        del self.users[username]
        self._log_audit("user_deleted", f"User {username} deleted")
        logger.info(f"User {username} deleted")

        return True

    def unlock_user(self, username: str) -> bool:
        """Unlock locked user account"""
        if username not in self.users:
            return False

        user = self.users[username]
        user.is_locked = False
        user.login_attempts = 0
        self._log_audit("user_unlocked", f"User {username} unlocked")

        return True

    def _log_audit(self, action: str, details: str):
        """Log audit event"""
        self.audit_log.append({
            "timestamp": datetime.now().isoformat(),
            "action": action,
            "details": details
        })

    def get_audit_log(self, limit: int = 100) -> List[Dict]:
        """Get audit log"""
        return self.audit_log[-limit:]

    def get_active_sessions(self) -> List[Dict]:
        """Get active user sessions"""
        active = []
        for token, session in list(self.sessions.items()):
            if session["expires_at"] > datetime.now():
                active.append({
                    **session,
                    "created_at": session["created_at"].isoformat(),
                    "expires_at": session["expires_at"].isoformat()
                })
            else:
                del self.sessions[token]

        return active


class AuthorizationManager:
    """Manages user permissions and authorization"""

    def __init__(self, auth_manager: AuthenticationManager):
        self.auth_manager = auth_manager
        self.role_matrix = RolePermissionMatrix()

    def has_permission(self, token: str, permission: Permission) -> bool:
        """Check if token holder has permission"""
        payload = self.auth_manager.verify_token(token)
        if not payload:
            return False

        role = UserRole(payload.get("role"))
        return self.role_matrix.has_permission(role, permission)

    def get_user_permissions(self, token: str) -> List[str]:
        """Get all permissions for token holder"""
        payload = self.auth_manager.verify_token(token)
        if not payload:
            return []

        role = UserRole(payload.get("role"))
        return [perm.value for perm in self.role_matrix.get_permissions(role)]

    def check_access(self, token: str, required_permission: Permission) -> bool:
        """Check if access is allowed"""
        if not token:
            return False

        payload = self.auth_manager.verify_token(token)
        if not payload:
            return False

        role = UserRole(payload.get("role"))
        return self.role_matrix.has_permission(role, required_permission)

    def get_role_permissions(self, role: UserRole) -> List[str]:
        """Get permissions for a role"""
        return [perm.value for perm in self.role_matrix.get_permissions(role)]


class TokenBlacklist:
    """Manages token blacklist for logout"""

    def __init__(self, cleanup_interval_seconds: int = 3600):
        self.blacklist = {}
        self.cleanup_interval = cleanup_interval_seconds

    def add_token(self, token: str, expires_at: datetime):
        """Add token to blacklist"""
        self.blacklist[token] = expires_at

    def is_blacklisted(self, token: str) -> bool:
        """Check if token is blacklisted"""
        if token not in self.blacklist:
            return False

        if self.blacklist[token] < datetime.now():
            del self.blacklist[token]
            return False

        return True

    def cleanup_expired(self):
        """Remove expired tokens from blacklist"""
        now = datetime.now()
        self.blacklist = {
            token: expires_at
            for token, expires_at in self.blacklist.items()
            if expires_at > now
        }


class SessionManager:
    """Manages user sessions"""

    def __init__(self, session_timeout_minutes: int = 60):
        self.sessions = {}
        self.session_timeout = timedelta(minutes=session_timeout_minutes)

    def create_session(self, user_id: str, token: str) -> Dict:
        """Create user session"""
        session_id = secrets.token_hex(16)
        session = {
            "session_id": session_id,
            "user_id": user_id,
            "token": token,
            "created_at": datetime.now(),
            "last_activity": datetime.now(),
            "ip_address": None,
            "user_agent": None,
            "is_active": True
        }
        self.sessions[session_id] = session
        return session

    def update_activity(self, session_id: str):
        """Update session last activity time"""
        if session_id in self.sessions:
            self.sessions[session_id]["last_activity"] = datetime.now()

    def is_session_active(self, session_id: str) -> bool:
        """Check if session is active"""
        if session_id not in self.sessions:
            return False

        session = self.sessions[session_id]
        if not session["is_active"]:
            return False

        time_since_activity = datetime.now() - session["last_activity"]
        if time_since_activity > self.session_timeout:
            session["is_active"] = False
            return False

        return True

    def end_session(self, session_id: str):
        """End user session"""
        if session_id in self.sessions:
            self.sessions[session_id]["is_active"] = False

    def get_user_sessions(self, user_id: str) -> List[Dict]:
        """Get all active sessions for user"""
        return [
            session for session in self.sessions.values()
            if session["user_id"] == user_id and session["is_active"]
        ]

    def cleanup_inactive(self):
        """Remove inactive sessions"""
        for session_id in list(self.sessions.keys()):
            if not self.is_session_active(session_id):
                del self.sessions[session_id]
