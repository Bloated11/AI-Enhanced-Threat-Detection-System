import logging
import json
from pathlib import Path

logger = logging.getLogger(__name__)

class SimpleGeoIPMapper:
    def __init__(self):
        self.cache = {}
        self.private_ranges = [
            ('10.0.0.0', '10.255.255.255'),
            ('172.16.0.0', '172.31.255.255'),
            ('192.168.0.0', '192.168.255.255'),
            ('127.0.0.0', '127.255.255.255'),
        ]
    
    def is_private_ip(self, ip):
        octets = list(map(int, ip.split('.')))
        
        if octets[0] == 10:
            return True
        if octets[0] == 172 and 16 <= octets[1] <= 31:
            return True
        if octets[0] == 192 and octets[1] == 168:
            return True
        if octets[0] == 127:
            return True
        
        return False
    
    def get_ip_location(self, ip_address):
        if ip_address in self.cache:
            return self.cache[ip_address]
        
        if self.is_private_ip(ip_address):
            location = {
                'ip': ip_address,
                'country': 'Private Network',
                'city': 'Internal',
                'latitude': 0,
                'longitude': 0,
                'is_private': True
            }
        else:
            location = self._lookup_external_ip(ip_address)
        
        self.cache[ip_address] = location
        return location
    
    def _lookup_external_ip(self, ip_address):
        try:
            import requests
            response = requests.get(f'https://ipapi.co/{ip_address}/json/', timeout=2)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'ip': ip_address,
                    'country': data.get('country_name', 'Unknown'),
                    'city': data.get('city', 'Unknown'),
                    'latitude': float(data.get('latitude', 0)),
                    'longitude': float(data.get('longitude', 0)),
                    'is_private': False
                }
        except Exception as e:
            logger.debug(f"GeoIP lookup failed for {ip_address}: {e}")
        
        return {
            'ip': ip_address,
            'country': 'Unknown',
            'city': 'Unknown',
            'latitude': 0,
            'longitude': 0,
            'is_private': False
        }
    
    def get_threat_locations(self, alerts):
        locations = []
        
        for alert in alerts:
            src_location = self.get_ip_location(alert.get('src_ip', ''))
            dst_location = self.get_ip_location(alert.get('dst_ip', ''))
            
            locations.append({
                'source': src_location,
                'destination': dst_location,
                'severity': alert.get('severity', 'UNKNOWN'),
                'attack_type': alert.get('alert_type', 'Unknown'),
                'timestamp': alert.get('timestamp')
            })
        
        return locations
    
    def get_geographic_heatmap(self, alerts, severity_filter=None):
        heatmap = {}
        
        for alert in alerts:
            if severity_filter and alert.get('severity') != severity_filter:
                continue
            
            src_ip = alert.get('src_ip', '')
            if src_ip:
                location = self.get_ip_location(src_ip)
                country = location['country']
                
                if country not in heatmap:
                    heatmap[country] = {
                        'count': 0,
                        'locations': [],
                        'severity_levels': {}
                    }
                
                heatmap[country]['count'] += 1
                heatmap[country]['locations'].append(location)
                
                severity = alert.get('severity', 'LOW')
                heatmap[country]['severity_levels'][severity] = heatmap[country]['severity_levels'].get(severity, 0) + 1
        
        return heatmap
    
    def get_top_threat_countries(self, alerts, limit=10):
        heatmap = self.get_geographic_heatmap(alerts)
        
        top_countries = sorted(
            heatmap.items(),
            key=lambda x: x[1]['count'],
            reverse=True
        )[:limit]
        
        return [
            {
                'country': country,
                'alert_count': data['count'],
                'severity_distribution': data['severity_levels'],
                'representative_ips': list(set([loc['ip'] for loc in data['locations']]))[:5]
            }
            for country, data in top_countries
        ]
    
    def clear_cache(self):
        self.cache.clear()
        logger.info("GeoIP cache cleared")

class ThreatMapGenerator:
    def __init__(self, geoip_mapper=None):
        self.mapper = geoip_mapper or SimpleGeoIPMapper()
    
    def generate_threat_map(self, alerts):
        threat_map = {
            'global': self.mapper.get_geographic_heatmap(alerts),
            'top_countries': self.mapper.get_top_threat_countries(alerts),
            'critical_threats': self.mapper.get_geographic_heatmap(alerts, 'CRITICAL'),
            'high_threats': self.mapper.get_geographic_heatmap(alerts, 'HIGH')
        }
        
        return threat_map
    
    def get_attack_paths(self, alerts, limit=20):
        paths = []
        
        for alert in alerts[:limit]:
            src_location = self.mapper.get_ip_location(alert.get('src_ip', ''))
            dst_location = self.mapper.get_ip_location(alert.get('dst_ip', ''))
            
            paths.append({
                'source': {
                    'ip': src_location['ip'],
                    'country': src_location['country'],
                    'coordinates': [src_location['longitude'], src_location['latitude']]
                },
                'destination': {
                    'ip': dst_location['ip'],
                    'country': dst_location['country'],
                    'coordinates': [dst_location['longitude'], dst_location['latitude']]
                },
                'attack_type': alert.get('alert_type', 'Unknown'),
                'severity': alert.get('severity', 'UNKNOWN'),
                'timestamp': alert.get('timestamp')
            })
        
        return paths
    
    def get_risk_score_by_country(self, alerts):
        risk_scores = {}
        
        for alert in alerts:
            src_location = self.mapper.get_ip_location(alert.get('src_ip', ''))
            country = src_location['country']
            
            severity_weight = {
                'CRITICAL': 100,
                'HIGH': 50,
                'MEDIUM': 20,
                'LOW': 5
            }
            
            weight = severity_weight.get(alert.get('severity', 'LOW'), 1)
            
            if country not in risk_scores:
                risk_scores[country] = 0
            
            risk_scores[country] += weight
        
        return sorted(
            risk_scores.items(),
            key=lambda x: x[1],
            reverse=True
        )
