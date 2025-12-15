# Deployment Guide - AI-Enhanced Threat Detection System

## Table of Contents
1. [System Requirements](#system-requirements)
2. [Installation](#installation)
3. [Configuration](#configuration)
4. [Running the System](#running-the-system)
5. [Real Network Traffic Capture](#real-network-traffic-capture)
6. [Linux Systemd Service](#linux-systemd-service)
7. [Docker Deployment](#docker-deployment)
8. [API Usage](#api-usage)
9. [Monitoring and Maintenance](#monitoring-and-maintenance)
10. [Troubleshooting](#troubleshooting)

## System Requirements

### Minimum Requirements
- **OS**: Windows 10+, Linux (Ubuntu 18.04+), macOS 10.13+
- **Python**: 3.8 or higher
- **RAM**: 2GB minimum, 4GB recommended
- **Disk**: 1GB free space minimum
- **Network**: Network card for packet capture (optional)

### Recommended for Production
- **OS**: Linux (Ubuntu 20.04 LTS or CentOS 8+)
- **Python**: 3.10+
- **RAM**: 8GB
- **Disk**: 10GB+ (for alert and traffic history)
- **CPU**: Multi-core processor
- **Network**: Dedicated or isolated network segment

## Installation

### Step 1: Clone/Download Project
```bash
cd /path/to/SEC
```

### Step 2: Create Virtual Environment (Recommended)
```bash
# Linux/macOS
python3 -m venv venv
source venv/bin/activate

# Windows
python -m venv venv
venv\Scripts\activate
```

### Step 3: Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt

# For real packet capture (Linux/macOS)
pip install scapy

# For Windows packet capture
pip install npcap
```

### Step 4: Directory Setup
```bash
mkdir -p logs
mkdir -p models
mkdir -p data
```

## Configuration

### Environment Variables
```bash
# Development (default)
export FLASK_ENV=development

# Production
export FLASK_ENV=production

# Custom API Key
export API_KEY=your-secure-api-key-here
```

### Configuration File (config.py)
Edit `config.py` to customize:

```python
# Network capture settings
PACKET_INTERFACE = "eth0"  # Network interface to capture from
PACKET_FILTER = "tcp or udp"  # BPF filter
PACKET_COUNT = 0  # 0 = unlimited

# API Settings
API_KEY_REQUIRED = True  # Require API key for endpoints
ANOMALY_THRESHOLD = 0.65  # Detection threshold

# Database
RETENTION_DAYS = 30  # Keep alerts for 30 days

# Flask Server
FLASK_PORT = 5000
FLASK_HOST = "0.0.0.0"

# Auto-retraining
AUTO_RETRAIN = True
RETRAIN_INTERVAL = 86400  # 24 hours
```

## Running the System

### Development Mode (Simulation)
```bash
python app_v2.py
```

Open browser: `http://localhost:5000`

**Steps:**
1. Click **Train Model** button
2. Wait for training to complete
3. Click **Start Simulation** to begin synthetic traffic analysis
4. Monitor alerts in real-time

### Production Mode (Real Traffic)
```bash
export FLASK_ENV=production
export API_KEY=your-production-key
python app_v2.py
```

**Steps:**
1. Train model: `curl -X POST http://localhost:5000/api/train -H "X-API-Key: your-key"`
2. Start packet capture: `curl -X POST http://localhost:5000/api/capture/start -H "X-API-Key: your-key"`
3. Monitor via dashboard or API

## Real Network Traffic Capture

### Prerequisites
- Administrator/root privileges
- Network access to monitor
- scapy library installed

### Linux Setup
```bash
# Install libpcap
sudo apt-get install libpcap-dev

# Run with elevated privileges
sudo python app_v2.py
```

### macOS Setup
```bash
# scapy works out of the box
# May need to authorize network access
python app_v2.py
```

### Windows Setup
```bash
# Install Npcap in WinPcap mode
# https://nmap.org/npcap/

# Run from Administrator command prompt
python app_v2.py
```

### Configure Network Interface
Edit `config.py`:
```python
# List available interfaces
from scapy.all import get_if_list
print(get_if_list())

# Set interface
PACKET_INTERFACE = "eth0"  # Linux
PACKET_INTERFACE = "en0"   # macOS
PACKET_INTERFACE = "Ethernet"  # Windows
```

## Linux Systemd Service

### Create Service File
```bash
sudo nano /etc/systemd/system/threat-detection.service
```

### Service Configuration
```ini
[Unit]
Description=AI-Enhanced Threat Detection System
After=network.target

[Service]
Type=simple
User=threat-detection
WorkingDirectory=/opt/threat-detection
Environment="FLASK_ENV=production"
Environment="API_KEY=your-production-key"
ExecStart=/opt/threat-detection/venv/bin/python app_v2.py
Restart=on-failure
RestartSec=10
StandardOutput=append:/var/log/threat-detection/app.log
StandardError=append:/var/log/threat-detection/error.log

[Install]
WantedBy=multi-user.target
```

### Enable and Start Service
```bash
# Reload systemd daemon
sudo systemctl daemon-reload

# Enable service on boot
sudo systemctl enable threat-detection

# Start service
sudo systemctl start threat-detection

# Check status
sudo systemctl status threat-detection

# View logs
sudo journalctl -u threat-detection -f
```

## Docker Deployment

### Build Docker Image
```dockerfile
FROM python:3.10-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install scapy

COPY . .

ENV FLASK_ENV=production
ENV API_KEY=docker-key

EXPOSE 5000

CMD ["python", "app_v2.py"]
```

### Build and Run
```bash
# Build image
docker build -t threat-detection:latest .

# Run container
docker run -d \
  --name threat-detection \
  --net host \
  -v /opt/threat-detection/logs:/app/logs \
  -v /opt/threat-detection/models:/app/models \
  -p 5000:5000 \
  -e FLASK_ENV=production \
  -e API_KEY=your-api-key \
  threat-detection:latest

# View logs
docker logs -f threat-detection

# Stop container
docker stop threat-detection
```

## API Usage

### Authentication
All endpoints require API key in production:
```bash
curl -X POST http://localhost:5000/api/train \
  -H "X-API-Key: your-api-key"
```

### Core Endpoints

#### Train Model
```bash
POST /api/train
```

#### Load Saved Model
```bash
POST /api/model/load
```

#### Start/Stop Simulation
```bash
POST /api/simulation/start
POST /api/simulation/stop
```

#### Real Packet Capture
```bash
POST /api/capture/start
POST /api/capture/stop
```

#### Get Alerts
```bash
GET /api/alerts?limit=50&days=7
GET /api/alerts/by-severity/CRITICAL
GET /api/alerts/by-ip/192.168.1.1
```

#### Acknowledge Alert
```bash
POST /api/alerts/{alert_id}/acknowledge
Body: {"note": "Investigated and resolved"}
```

#### Statistics
```bash
GET /api/statistics
GET /api/timeline?minutes=60
```

#### Health Check
```bash
GET /api/health
```

## Monitoring and Maintenance

### Log Files
```bash
logs/
├── threat_detection.log    # Main application log
├── threat_detector.log     # Model training logs
├── traffic_analyzer.log    # Traffic analysis logs
└── alert_system.log        # Alert processing logs
```

### View Logs
```bash
# All logs
tail -f logs/*.log

# Specific component
tail -f logs/threat_detector.log
```

### Database Maintenance
```bash
# Automatic cleanup runs hourly
# Manual cleanup (remove alerts older than 30 days)
python -c "from database import DatabaseManager; db = DatabaseManager(); db.cleanup_old_data(30)"
```

### Model Monitoring
```bash
# Check model accuracy
curl http://localhost:5000/api/statistics

# Load new trained model
curl -X POST http://localhost:5000/api/model/load
```

### Performance Monitoring
Monitor key metrics:
- `total_flows`: Traffic volume
- `anomalies_detected`: Detection rate
- `threat_level`: Overall system risk
- `avg_anomaly_score`: Average threat confidence

### Database Size
```bash
# Check database size
ls -lh threat_detection.db

# Archive old data
sqlite3 threat_detection.db \
  "DELETE FROM alerts WHERE timestamp < datetime('now', '-90 days');"
```

## Troubleshooting

### Issue: "Permission denied" for packet capture
```bash
# Run with sudo (Linux/macOS)
sudo python app_v2.py

# Or grant capabilities
sudo setcap cap_net_raw+ep /usr/bin/python3
```

### Issue: Port already in use
```bash
# Find process using port
lsof -i :5000

# Change port in config.py
FLASK_PORT = 5001
```

### Issue: Model file not found
```bash
# Ensure models directory exists
mkdir -p models

# Train new model
curl -X POST http://localhost:5000/api/train
```

### Issue: Database errors
```bash
# Check database integrity
sqlite3 threat_detection.db "PRAGMA integrity_check;"

# Backup and reset
cp threat_detection.db threat_detection.db.backup
rm threat_detection.db
python app_v2.py  # Will recreate fresh database
```

### Issue: High CPU usage
```bash
# Reduce analysis rate
# Edit traffic_analyzer.py or adjust BATCH_SIZE in config.py
# Increase sleep time in simulation
```

### Issue: Out of memory
```bash
# Reduce buffer sizes in config.py
BUFFER_SIZE = 500  # Instead of 1000
MAX_ALERTS = 5000  # Instead of 10000

# Enable aggressive cleanup
RETENTION_DAYS = 7  # Instead of 30
```

### Debug Mode
```bash
# Enable debug logging
export LOGGING_LEVEL=DEBUG

# Run with Flask debug
export FLASK_ENV=development
python app_v2.py
```

## Performance Tuning

### High-Volume Traffic
```python
# config.py
BATCH_SIZE = 64  # Increase batch size
BUFFER_SIZE = 2000  # Increase buffer
ANOMALY_THRESHOLD = 0.70  # Adjust threshold
```

### Low-Resource Systems
```python
# config.py
BATCH_SIZE = 16
BUFFER_SIZE = 250
ANOMALY_THRESHOLD = 0.65
RETENTION_DAYS = 7
```

## Backup and Recovery

### Backup Procedure
```bash
# Full backup
tar -czf threat-detection-backup.tar.gz \
  threat_detection.db \
  models/ \
  logs/

# Store in secure location
cp threat-detection-backup.tar.gz /backup/location/
```

### Restore Procedure
```bash
# Stop service
sudo systemctl stop threat-detection

# Restore files
tar -xzf threat-detection-backup.tar.gz

# Start service
sudo systemctl start threat-detection
```

## Security Best Practices

1. **Use API Key Authentication**
   - Generate secure keys in production
   - Rotate keys regularly

2. **Network Security**
   - Use HTTPS with proper certificates
   - Restrict dashboard access to authorized IPs
   - Monitor API access logs

3. **Data Protection**
   - Enable database encryption
   - Secure backups with encryption
   - Comply with data retention policies

4. **System Hardening**
   - Run service with minimal privileges
   - Use dedicated user account
   - Keep dependencies updated

5. **Monitoring**
   - Set up alerts for system health
   - Monitor resource utilization
   - Track API usage and errors

---

For issues or questions, check the application logs and review the README.md file.
