# API Documentation - Threat Detection System

## Base URL
```
http://localhost:5000
```

## Authentication
All endpoints (except `/health`) require an API key in production mode:

**Header:**
```
X-API-Key: your-api-key
```

**Example:**
```bash
curl -X GET http://localhost:5000/api/statistics \
  -H "X-API-Key: your-api-key"
```

## Response Format

All responses are JSON format:

### Success Response
```json
{
  "message": "Operation successful",
  "status": "success",
  "data": {}
}
```

### Error Response
```json
{
  "error": "Description of error",
  "status": "error"
}
```

## Endpoints

### 1. Health Check
Check if system is running (no authentication required).

**Endpoint:**
```
GET /api/health
```

**Response (200):**
```json
{
  "status": "healthy",
  "timestamp": "2024-01-15T10:30:45.123456",
  "training_complete": true,
  "simulation_running": false
}
```

---

### 2. Get System Status
Get current system status and components health.

**Endpoint:**
```
GET /api/status
```

**Response (200):**
```json
{
  "training_complete": true,
  "simulation_running": false,
  "packet_capture_running": false,
  "packet_stats": {
    "is_running": false,
    "packet_count": 1250,
    "interface": "eth0",
    "scapy_available": true
  }
}
```

---

### 3. Train Model
Train a new threat detection model on synthetic data.

**Endpoint:**
```
POST /api/train
```

**Response (202 - Accepted):**
```json
{
  "message": "Model training started",
  "status": "success"
}
```

**Response (200 - Already trained):**
```json
{
  "message": "Model already trained",
  "status": "info"
}
```

**Note:** Training runs asynchronously. Check `/api/status` to verify completion.

---

### 4. Load Saved Model
Load a previously trained model from disk.

**Endpoint:**
```
POST /api/model/load
```

**Response (200):**
```json
{
  "message": "Model loaded successfully",
  "status": "success"
}
```

**Response (400 - Model not found):**
```json
{
  "error": "Failed to load model",
  "status": "error"
}
```

---

### 5. Start Simulation
Begin synthetic traffic generation and analysis.

**Endpoint:**
```
POST /api/simulation/start
```

**Prerequisites:**
- Model must be trained first

**Response (200):**
```json
{
  "message": "Simulation started",
  "status": "success"
}
```

**Response (400 - Model not trained):**
```json
{
  "error": "Model not trained yet",
  "status": "error"
}
```

---

### 6. Stop Simulation
Stop synthetic traffic generation.

**Endpoint:**
```
POST /api/simulation/stop
```

**Response (200):**
```json
{
  "message": "Simulation stopped",
  "status": "success"
}
```

---

### 7. Start Packet Capture
Begin capturing real network traffic (requires scapy and elevated privileges).

**Endpoint:**
```
POST /api/capture/start
```

**Prerequisites:**
- Model must be trained first
- scapy library must be installed
- Administrator/root privileges required

**Response (200):**
```json
{
  "message": "Packet capture started",
  "status": "success"
}
```

**Response (400 - Prerequisites not met):**
```json
{
  "error": "Failed to start packet capture",
  "status": "error"
}
```

---

### 8. Stop Packet Capture
Stop capturing real network traffic.

**Endpoint:**
```
POST /api/capture/stop
```

**Response (200):**
```json
{
  "message": "Packet capture stopped",
  "status": "success"
}
```

---

### 9. Get Statistics
Get comprehensive system statistics and performance metrics.

**Endpoint:**
```
GET /api/statistics
```

**Response (200):**
```json
{
  "traffic": {
    "total_flows": 1250,
    "anomalies_detected": 45,
    "normal_flows": 1205,
    "threat_level": "MEDIUM"
  },
  "alerts": {
    "total_alerts": 45,
    "by_severity": {
      "CRITICAL": 3,
      "HIGH": 12,
      "MEDIUM": 20,
      "LOW": 10
    },
    "by_type": {
      "Port Scan": 15,
      "DDoS Attack": 8,
      "Data Exfiltration": 5,
      "Anomalous Traffic": 17
    },
    "acknowledged": 25,
    "unacknowledged": 20
  },
  "database": {
    "total_alerts": 45,
    "critical": 3,
    "high": 12,
    "acknowledged": 25,
    "unacknowledged": 20
  },
  "detection_accuracy": 0.92,
  "false_positive_rate": 0.035
}
```

---

### 10. Get Recent Alerts
Retrieve recent alerts with optional filtering.

**Endpoint:**
```
GET /api/alerts
```

**Query Parameters:**
| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| limit | integer | 50 | Max alerts to return (max 1000) |
| days | integer | 7 | Look back period in days |

**Example:**
```
GET /api/alerts?limit=20&days=1
```

**Response (200):**
```json
{
  "alerts": [
    {
      "id": "abc123xyz",
      "timestamp": "2024-01-15T10:25:30.123456",
      "alert_type": "Port Scan",
      "severity": "HIGH",
      "src_ip": "192.168.1.105",
      "dst_ip": "10.0.0.1",
      "src_port": 12345,
      "dst_port": 22,
      "protocol": "TCP",
      "anomaly_score": 0.78,
      "description": "Detected Port Scan attack",
      "acknowledged": false,
      "notes": null,
      "investigation_status": "NEW"
    }
  ],
  "count": 1
}
```

---

### 11. Get Alerts by Severity
Filter alerts by severity level.

**Endpoint:**
```
GET /api/alerts/by-severity/{severity}
```

**Path Parameters:**
| Parameter | Valid Values |
|-----------|-------------|
| severity | LOW, MEDIUM, HIGH, CRITICAL |

**Query Parameters:**
| Parameter | Type | Default |
|-----------|------|---------|
| limit | integer | 100 |

**Example:**
```
GET /api/alerts/by-severity/CRITICAL?limit=50
```

**Response (200):**
```json
{
  "alerts": [...],
  "count": 3
}
```

**Response (400 - Invalid severity):**
```json
{
  "error": "Invalid severity. Must be one of: LOW, MEDIUM, HIGH, CRITICAL",
  "status": "error"
}
```

---

### 12. Get Alerts by IP Address
Find all alerts involving a specific IP.

**Endpoint:**
```
GET /api/alerts/by-ip/{ip_address}
```

**Path Parameters:**
| Parameter | Type | Format |
|-----------|------|--------|
| ip_address | string | IPv4 address (e.g., 192.168.1.1) |

**Query Parameters:**
| Parameter | Type | Default |
|-----------|------|---------|
| limit | integer | 100 |

**Example:**
```
GET /api/alerts/by-ip/192.168.1.1?limit=50
```

**Response (200):**
```json
{
  "alerts": [...],
  "count": 5
}
```

---

### 13. Get Top Malicious IPs
Get list of IPs with most detected anomalies.

**Endpoint:**
```
GET /api/alerts/top-ips
```

**Query Parameters:**
| Parameter | Type | Default |
|-----------|------|---------|
| limit | integer | 5 |

**Example:**
```
GET /api/alerts/top-ips?limit=10
```

**Response (200):**
```json
{
  "top_ips": [
    {
      "ip": "192.168.1.105",
      "count": 12
    },
    {
      "ip": "10.0.0.5",
      "count": 8
    },
    {
      "ip": "172.16.0.10",
      "count": 5
    }
  ],
  "count": 3
}
```

---

### 14. Acknowledge Alert
Mark an alert as acknowledged with optional investigation note.

**Endpoint:**
```
POST /api/alerts/{alert_id}/acknowledge
```

**Path Parameters:**
| Parameter | Type |
|-----------|------|
| alert_id | string |

**Request Body:**
```json
{
  "note": "Investigated - confirmed benign activity"
}
```

**Response (200):**
```json
{
  "status": "success",
  "message": "Alert acknowledged"
}
```

**Response (404 - Alert not found):**
```json
{
  "status": "error",
  "message": "Alert not found"
}
```

---

### 15. Get Timeline Data
Get alert timeline for visualization.

**Endpoint:**
```
GET /api/timeline
```

**Query Parameters:**
| Parameter | Type | Default |
|-----------|------|---------|
| minutes | integer | 60 |

**Example:**
```
GET /api/timeline?minutes=120
```

**Response (200):**
```json
{
  "timeline": {
    "10:30": {"normal": 5, "anomaly": 0},
    "10:29": {"normal": 3, "anomaly": 2},
    "10:28": {"normal": 8, "anomaly": 1},
    ...
  }
}
```

---

## Error Codes

| Code | Description |
|------|-------------|
| 200 | OK - Request successful |
| 202 | Accepted - Async operation started |
| 400 | Bad Request - Invalid parameters |
| 401 | Unauthorized - Missing or invalid API key |
| 404 | Not Found - Resource not found |
| 500 | Internal Server Error - Server error |

---

## Rate Limiting

Currently no rate limiting implemented. For production deployment, consider adding rate limiting:

```python
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)
```

---

## Example Usage

### Complete Workflow

```bash
API_KEY="your-api-key"

# 1. Check health
curl http://localhost:5000/api/health

# 2. Train model
curl -X POST http://localhost:5000/api/train \
  -H "X-API-Key: $API_KEY"

# 3. Start simulation
curl -X POST http://localhost:5000/api/simulation/start \
  -H "X-API-Key: $API_KEY"

# 4. Get recent alerts
curl "http://localhost:5000/api/alerts?limit=10" \
  -H "X-API-Key: $API_KEY"

# 5. Get statistics
curl http://localhost:5000/api/statistics \
  -H "X-API-Key: $API_KEY"

# 6. Acknowledge alert
curl -X POST http://localhost:5000/api/alerts/{alert_id}/acknowledge \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"note": "Investigated - benign"}'

# 7. Stop simulation
curl -X POST http://localhost:5000/api/simulation/stop \
  -H "X-API-Key: $API_KEY"
```

---

## Webhook Integration (Future)

Consider implementing webhooks for critical alerts:

```python
@app.route('/api/webhooks/register', methods=['POST'])
def register_webhook():
    """Register webhook for alert notifications"""
    pass
```

---

For more information, see:
- [README.md](README.md) - System overview
- [DEPLOYMENT.md](DEPLOYMENT.md) - Deployment guide
- [config.py](config.py) - Configuration options
