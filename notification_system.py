import smtplib
import logging
import json
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from config import get_config

logger = logging.getLogger(__name__)
config = get_config()

class SlackNotifier:
    def __init__(self, webhook_url=None):
        self.webhook_url = webhook_url or config.SLACK_WEBHOOK_URL
        self.enabled = bool(self.webhook_url)
    
    def send_alert(self, alert):
        if not self.enabled:
            return False
        
        try:
            import requests
            
            if isinstance(alert, dict):
                severity = alert.get('severity', 'UNKNOWN')
                alert_type = alert.get('alert_type', 'Unknown')
                src_ip = alert.get('src_ip', 'N/A')
                dst_ip = alert.get('dst_ip', 'N/A')
                anomaly_score = alert.get('anomaly_score', 0)
            else:
                severity = alert.severity.name
                alert_type = alert.alert_type.value
                src_ip = alert.src_ip
                dst_ip = alert.dst_ip
                anomaly_score = alert.anomaly_score
            
            color_map = {
                'LOW': '#36a64f',
                'MEDIUM': '#ff9800',
                'HIGH': '#ff5722',
                'CRITICAL': '#d32f2f'
            }
            color = color_map.get(severity, '#757575')
            
            message = {
                'attachments': [
                    {
                        'color': color,
                        'title': f'{severity} - {alert_type}',
                        'text': f'Anomalous network traffic detected',
                        'fields': [
                            {
                                'title': 'Source IP',
                                'value': src_ip,
                                'short': True
                            },
                            {
                                'title': 'Destination IP',
                                'value': dst_ip,
                                'short': True
                            },
                            {
                                'title': 'Anomaly Score',
                                'value': f'{anomaly_score:.2%}',
                                'short': True
                            },
                            {
                                'title': 'Severity',
                                'value': severity,
                                'short': True
                            }
                        ],
                        'footer': 'SEC Threat Detection',
                        'ts': int(datetime.now().timestamp())
                    }
                ]
            }
            
            response = requests.post(
                self.webhook_url,
                json=message,
                timeout=5
            )
            
            if response.status_code == 200:
                logger.info(f"Slack alert sent for {alert_type}")
                return True
            else:
                logger.error(f"Failed to send Slack alert: {response.text}")
                return False
        
        except Exception as e:
            logger.error(f"Error sending Slack notification: {e}")
            return False

class EmailNotifier:
    def __init__(self, smtp_host=None, smtp_port=None, sender_email=None, password=None):
        self.smtp_host = smtp_host or config.SMTP_HOST
        self.smtp_port = smtp_port or config.SMTP_PORT
        self.sender_email = sender_email or config.SENDER_EMAIL
        self.password = password or config.SMTP_PASSWORD
        self.enabled = all([self.smtp_host, self.sender_email])
    
    def send_alert(self, alert, recipient_emails=None):
        if not self.enabled:
            return False
        
        recipient_emails = recipient_emails or config.ALERT_EMAIL_RECIPIENTS
        if not recipient_emails:
            return False
        
        try:
            if isinstance(alert, dict):
                severity = alert.get('severity', 'UNKNOWN')
                alert_type = alert.get('alert_type', 'Unknown')
                src_ip = alert.get('src_ip', 'N/A')
                dst_ip = alert.get('dst_ip', 'N/A')
                anomaly_score = alert.get('anomaly_score', 0)
                timestamp = alert.get('timestamp', datetime.now().isoformat())
            else:
                severity = alert.severity.name
                alert_type = alert.alert_type.value
                src_ip = alert.src_ip
                dst_ip = alert.dst_ip
                anomaly_score = alert.anomaly_score
                timestamp = alert.timestamp.isoformat()
            
            subject = f'[{severity}] Threat Alert: {alert_type}'
            
            body = f"""
            Security Threat Alert
            
            Severity: {severity}
            Attack Type: {alert_type}
            
            Source IP: {src_ip}
            Destination IP: {dst_ip}
            Anomaly Score: {anomaly_score:.2%}
            Timestamp: {timestamp}
            
            Please review this alert in the dashboard and take appropriate action.
            
            SEC Threat Detection System
            """
            
            msg = MIMEMultipart()
            msg['From'] = self.sender_email
            msg['To'] = ', '.join(recipient_emails)
            msg['Subject'] = subject
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10)
            server.starttls()
            server.login(self.sender_email, self.password)
            server.send_message(msg)
            server.quit()
            
            logger.info(f"Email alert sent to {recipient_emails}")
            return True
        
        except Exception as e:
            logger.error(f"Error sending email notification: {e}")
            return False

class NotificationManager:
    def __init__(self):
        self.slack = SlackNotifier()
        self.email = EmailNotifier()
        self.notification_log = []
    
    def notify_critical_alert(self, alert, send_slack=True, send_email=True):
        results = {
            'slack': False,
            'email': False
        }
        
        if send_slack and self.slack.enabled:
            results['slack'] = self.slack.send_alert(alert)
        
        if send_email and self.email.enabled:
            results['email'] = self.email.send_alert(alert)
        
        self.notification_log.append({
            'timestamp': datetime.now().isoformat(),
            'alert': alert if isinstance(alert, dict) else alert.to_dict(),
            'results': results
        })
        
        return results
    
    def notify_incident(self, incident, message=''):
        slack_message = {
            'attachments': [
                {
                    'color': '#d32f2f',
                    'title': f'Security Incident: {incident.id}',
                    'text': message or 'Multiple related threats detected',
                    'fields': [
                        {
                            'title': 'Alert Count',
                            'value': str(len(incident.alerts)),
                            'short': True
                        },
                        {
                            'title': 'Severity',
                            'value': incident.severity,
                            'short': True
                        },
                        {
                            'title': 'Source IPs',
                            'value': ', '.join(list(incident.src_ips)[:5]),
                            'short': False
                        },
                        {
                            'title': 'Attack Types',
                            'value': ', '.join(list(incident.attack_types)),
                            'short': False
                        }
                    ],
                    'footer': 'SEC Threat Detection',
                    'ts': int(datetime.now().timestamp())
                }
            ]
        }
        
        if self.slack.enabled:
            try:
                import requests
                requests.post(self.slack.webhook_url, json=slack_message, timeout=5)
                logger.info(f"Incident notification sent for {incident.id}")
            except Exception as e:
                logger.error(f"Failed to send incident notification: {e}")
    
    def get_notification_log(self, limit=100):
        return self.notification_log[-limit:]
