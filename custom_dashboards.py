import hashlib
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

@dataclass
class Widget:
    widget_id: str
    widget_type: str
    title: str
    data_source: str
    query: Dict
    refresh_interval: int
    position: Dict
    size: Dict

@dataclass
class Dashboard:
    dashboard_id: str
    name: str
    description: str
    owner: str
    organization: str
    widgets: List[Widget]
    created_at: str
    updated_at: str
    is_public: bool

class DashboardBuilder:
    def __init__(self):
        self.dashboards: Dict[str, Dashboard] = {}
        self.dashboard_templates: Dict[str, Dict] = {}
        self.widget_library: Dict[str, Dict] = {}
        self._initialize_templates()
    
    def _initialize_templates(self):
        self.dashboard_templates = {
            'executive_summary': {
                'name': 'Executive Summary',
                'description': 'High-level threat overview',
                'widgets': ['alert_summary', 'threat_map', 'incident_timeline']
            },
            'soc_operations': {
                'name': 'SOC Operations',
                'description': 'Real-time SOC dashboard',
                'widgets': ['live_alerts', 'alert_trends', 'top_threats', 'open_cases']
            },
            'threat_hunting': {
                'name': 'Threat Hunting',
                'description': 'Threat hunting analytics',
                'widgets': ['hunt_results', 'campaign_tracking', 'indicators', 'anomalies']
            },
            'compliance': {
                'name': 'Compliance',
                'description': 'Compliance monitoring',
                'widgets': ['policy_violations', 'audit_log', 'coverage_status']
            }
        }
    
    def create_dashboard(self, name: str, organization: str, owner: str, 
                        template: str = None, is_public: bool = False) -> Dashboard:
        dashboard_id = hashlib.sha256(f"{name}{organization}{datetime.now()}".encode()).hexdigest()[:16]
        
        dashboard = Dashboard(
            dashboard_id=dashboard_id,
            name=name,
            description=f"Dashboard: {name}",
            owner=owner,
            organization=organization,
            widgets=[],
            created_at=datetime.now().isoformat(),
            updated_at=datetime.now().isoformat(),
            is_public=is_public
        )
        
        if template and template in self.dashboard_templates:
            template_config = self.dashboard_templates[template]
            for widget_name in template_config['widgets']:
                widget = self._create_widget_from_template(widget_name, len(dashboard.widgets))
                dashboard.widgets.append(widget)
        
        self.dashboards[dashboard_id] = dashboard
        return dashboard
    
    def _create_widget_from_template(self, widget_type: str, position_index: int) -> Widget:
        widget_id = hashlib.sha256(f"{widget_type}{datetime.now()}".encode()).hexdigest()[:16]
        
        widget_configs = {
            'alert_summary': {
                'title': 'Alert Summary',
                'data_source': 'alerts',
                'query': {'group_by': 'severity', 'time_range': '24h'}
            },
            'threat_map': {
                'title': 'Geographic Threat Map',
                'data_source': 'threats',
                'query': {'type': 'geographic', 'limit': 100}
            },
            'live_alerts': {
                'title': 'Live Alerts',
                'data_source': 'alerts',
                'query': {'order_by': 'timestamp', 'limit': 50}
            },
            'alert_trends': {
                'title': 'Alert Trends',
                'data_source': 'alerts',
                'query': {'type': 'timeseries', 'interval': 'hourly'}
            }
        }
        
        config = widget_configs.get(widget_type, {})
        
        return Widget(
            widget_id=widget_id,
            widget_type=widget_type,
            title=config.get('title', widget_type),
            data_source=config.get('data_source', 'default'),
            query=config.get('query', {}),
            refresh_interval=60,
            position={'x': (position_index % 2) * 6, 'y': (position_index // 2) * 4},
            size={'width': 6, 'height': 4}
        )
    
    def add_widget_to_dashboard(self, dashboard_id: str, widget: Widget) -> bool:
        if dashboard_id not in self.dashboards:
            return False
        
        self.dashboards[dashboard_id].widgets.append(widget)
        self.dashboards[dashboard_id].updated_at = datetime.now().isoformat()
        return True
    
    def update_dashboard(self, dashboard_id: str, updates: Dict) -> bool:
        if dashboard_id not in self.dashboards:
            return False
        
        dashboard = self.dashboards[dashboard_id]
        
        if 'name' in updates:
            dashboard.name = updates['name']
        if 'description' in updates:
            dashboard.description = updates['description']
        if 'is_public' in updates:
            dashboard.is_public = updates['is_public']
        
        dashboard.updated_at = datetime.now().isoformat()
        return True
    
    def get_dashboard(self, dashboard_id: str) -> Optional[Dict]:
        dashboard = self.dashboards.get(dashboard_id)
        if not dashboard:
            return None
        
        return {
            'dashboard_id': dashboard.dashboard_id,
            'name': dashboard.name,
            'description': dashboard.description,
            'owner': dashboard.owner,
            'organization': dashboard.organization,
            'widgets': [
                {
                    'widget_id': w.widget_id,
                    'widget_type': w.widget_type,
                    'title': w.title,
                    'data_source': w.data_source,
                    'position': w.position,
                    'size': w.size
                } for w in dashboard.widgets
            ],
            'created_at': dashboard.created_at,
            'updated_at': dashboard.updated_at,
            'is_public': dashboard.is_public
        }
    
    def get_org_dashboards(self, organization: str) -> List[Dict]:
        org_dashboards = [
            self.get_dashboard(d.dashboard_id) 
            for d in self.dashboards.values() 
            if d.organization == organization
        ]
        return org_dashboards
    
    def delete_dashboard(self, dashboard_id: str) -> bool:
        if dashboard_id in self.dashboards:
            del self.dashboards[dashboard_id]
            return True
        return False

class WidgetDataProvider:
    def __init__(self):
        self.data_cache: Dict[str, Dict] = {}
    
    def get_alert_summary_data(self, time_range: str = '24h') -> Dict:
        return {
            'critical': 15,
            'high': 42,
            'medium': 108,
            'low': 237,
            'total': 402
        }
    
    def get_threat_map_data(self, limit: int = 100) -> List[Dict]:
        return [
            {'latitude': 40.7128, 'longitude': -74.0060, 'severity': 'critical', 'count': 5},
            {'latitude': 34.0522, 'longitude': -118.2437, 'severity': 'high', 'count': 12},
            {'latitude': 41.8781, 'longitude': -87.6298, 'severity': 'medium', 'count': 8}
        ]
    
    def get_alert_trends(self, interval: str = 'hourly', hours: int = 24) -> List[Dict]:
        trends = []
        for i in range(hours):
            trends.append({
                'hour': i,
                'critical': 2 + (i % 3),
                'high': 5 + (i % 4),
                'medium': 10 + (i % 5)
            })
        return trends
    
    def get_live_alerts(self, limit: int = 50) -> List[Dict]:
        return [
            {
                'alert_id': f'alert_{i}',
                'title': f'Threat Alert {i}',
                'severity': ['critical', 'high', 'medium', 'low'][i % 4],
                'timestamp': datetime.now().isoformat(),
                'source_ip': f'192.168.{i % 256}.{i % 256}'
            }
            for i in range(limit)
        ]
    
    def get_open_incidents(self) -> List[Dict]:
        return [
            {
                'incident_id': f'incident_{i}',
                'title': f'Active Incident {i}',
                'severity': ['critical', 'high', 'medium'][i % 3],
                'alerts': 10 + (i * 5),
                'status': 'in_progress'
            }
            for i in range(5)
        ]
    
    def get_top_threats(self, limit: int = 10) -> List[Dict]:
        return [
            {
                'rank': i + 1,
                'threat_name': f'Threat_{i}',
                'detections': 100 - (i * 10),
                'severity': ['critical', 'high', 'medium'][(100 - (i * 10)) // 40]
            }
            for i in range(limit)
        ]

class DashboardRenderer:
    def __init__(self):
        self.data_provider = WidgetDataProvider()
    
    def render_widget(self, widget: Dict) -> Dict:
        widget_type = widget.get('widget_type')
        
        if widget_type == 'alert_summary':
            data = self.data_provider.get_alert_summary_data()
        elif widget_type == 'threat_map':
            data = self.data_provider.get_threat_map_data()
        elif widget_type == 'alert_trends':
            data = self.data_provider.get_alert_trends()
        elif widget_type == 'live_alerts':
            data = self.data_provider.get_live_alerts()
        elif widget_type == 'open_cases':
            data = self.data_provider.get_open_incidents()
        elif widget_type == 'top_threats':
            data = self.data_provider.get_top_threats()
        else:
            data = {}
        
        return {
            'widget_id': widget.get('widget_id'),
            'widget_type': widget_type,
            'title': widget.get('title'),
            'data': data,
            'rendered_at': datetime.now().isoformat()
        }
    
    def render_dashboard(self, dashboard: Dict) -> Dict:
        rendered_widgets = []
        
        for widget in dashboard.get('widgets', []):
            rendered_widgets.append(self.render_widget(widget))
        
        return {
            'dashboard_id': dashboard.get('dashboard_id'),
            'name': dashboard.get('name'),
            'widgets': rendered_widgets,
            'rendered_at': datetime.now().isoformat()
        }

class DashboardExporter:
    def export_to_json(self, dashboard: Dict) -> str:
        return json.dumps(dashboard, indent=2, default=str)
    
    def export_to_html(self, dashboard: Dict) -> str:
        html = f"""
        <html>
        <head>
            <title>{dashboard.get('name')} Dashboard</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .widget {{ border: 1px solid #ddd; padding: 15px; margin: 10px; border-radius: 5px; }}
                .widget-title {{ font-size: 18px; font-weight: bold; margin-bottom: 10px; }}
                .widget-data {{ padding: 10px; background-color: #f5f5f5; }}
            </style>
        </head>
        <body>
            <h1>{dashboard.get('name')}</h1>
            <p>{dashboard.get('description')}</p>
        """
        
        for widget in dashboard.get('widgets', []):
            html += f"""
            <div class='widget'>
                <div class='widget-title'>{widget.get('title')}</div>
                <div class='widget-data'>{widget.get('widget_type')}</div>
            </div>
            """
        
        html += """
        </body>
        </html>
        """
        return html
