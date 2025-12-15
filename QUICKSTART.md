# Quick Start Guide

## 5-Minute Setup (Windows)

### Prerequisites
- Python 3.8+ installed
- 2GB RAM available
- Administrator access (for packet capture)

### Installation

**1. Install Dependencies**
```bash
pip install -r requirements.txt
```

**2. Create Directories**
```bash
mkdir logs models data
```

**3. Start the System**

**Option A: Development (Simulation)**
```bash
python app_v2.py
```

**Option B: Production (Real Traffic)**
```bash
# Run from Administrator command prompt
start_production.bat
```

### First Run

1. **Open Dashboard**
   - Browser: `http://localhost:5000`

2. **Train Model**
   - Click "Train Model" button
   - Wait 30-60 seconds for training to complete
   - Check status: Model trained ✓

3. **Generate Threats**

   **Simulation (Synthetic Data):**
   - Click "Start Simulation" button
   - Watch alerts appear in real-time
   - View statistics and top malicious IPs

   **Real Traffic (Scapy):**
   - Click "Start Capture" button
   - System analyzes actual network traffic
   - Detects real security threats

4. **Monitor Alerts**
   - Red (CRITICAL): Immediate attention needed
   - Orange (HIGH): Investigate soon
   - Yellow (MEDIUM): Monitor trend
   - Green (LOW): Normal variations

5. **Acknowledge Alerts**
   - Click alert to view details
   - Add investigation notes
   - Mark as acknowledged

---

## Linux Quick Start

### Installation
```bash
# Clone or navigate to project
cd /opt/threat-detection

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create directories
mkdir -p logs models data

# Create .env file
cp .env.example .env
```

### Start Development
```bash
export FLASK_ENV=development
python app_v2.py
```

### Start Production (with real traffic)
```bash
# Install pcap library
sudo apt-get install libpcap-dev

# Run with elevated privileges
sudo bash -c "FLASK_ENV=production python app_v2.py"
```

### Background Service
```bash
# Using systemd
sudo systemctl start threat-detection
sudo systemctl status threat-detection
sudo journalctl -u threat-detection -f

# View logs
tail -f logs/threat_detection.log
```

---

## API Quick Test

### Test Endpoints

```bash
# Health check (no auth required)
curl http://localhost:5000/api/health

# Train model
curl -X POST http://localhost:5000/api/train \
  -H "X-API-Key: dev-key-12345"

# Get statistics
curl http://localhost:5000/api/statistics \
  -H "X-API-Key: dev-key-12345"

# Get recent alerts
curl "http://localhost:5000/api/alerts?limit=10" \
  -H "X-API-Key: dev-key-12345"

# Get top malicious IPs
curl http://localhost:5000/api/alerts/top-ips \
  -H "X-API-Key: dev-key-12345"
```

---

## Common Tasks

### Change Detection Sensitivity
Edit `config.py`:
```python
ANOMALY_THRESHOLD = 0.70  # Higher = stricter (0.50-0.80)
CRITICAL_THRESHOLD = 0.85
```

### Monitor Specific Network Interface
Edit `config.py`:
```python
PACKET_INTERFACE = "eth0"  # Linux
PACKET_INTERFACE = "en0"   # macOS
PACKET_INTERFACE = "Ethernet"  # Windows
```

### Enable Security (API Key)
Edit `config.py`:
```python
API_KEY_REQUIRED = True
API_KEY = "your-secure-key-here"
```

### View Logs
```bash
# All logs
tail -f logs/*.log

# Specific component
tail -f logs/threat_detection.log

# Real-time errors
tail -f logs/threat_detector.log
```

### Check Database
```bash
# View database size
ls -lh threat_detection.db

# Query alerts count
sqlite3 threat_detection.db "SELECT COUNT(*) FROM alerts;"

# List critical alerts
sqlite3 threat_detection.db \
  "SELECT timestamp, severity, src_ip FROM alerts WHERE severity='CRITICAL';"
```

---

## Performance Monitoring

### Key Metrics

Check `/api/statistics` for:
- **total_flows**: Network traffic volume
- **anomalies_detected**: Threat count
- **detection_accuracy**: Model performance (%)
- **threat_level**: System risk (LOW/MEDIUM/HIGH/CRITICAL)

### Dashboard Widgets

- **Status Bar**: Real-time counts and threat level
- **Recent Alerts**: Latest detected threats with severity
- **Top Malicious IPs**: Most problematic IP addresses
- **Timeline**: Alert trends over time

---

## Troubleshooting

### Issue: "Model not trained yet"
```bash
# Ensure model is trained first
curl -X POST http://localhost:5000/api/train
```

### Issue: Port 5000 already in use
```bash
# Find what's using port 5000
lsof -i :5000

# Change port in config.py
FLASK_PORT = 5001
```

### Issue: Permission denied (packet capture)
```bash
# Linux: Run with sudo
sudo python app_v2.py

# Windows: Run Command Prompt as Administrator
```

### Issue: No alerts appearing
```bash
# Check logs
tail logs/threat_detection.log

# Verify simulation/capture is running
curl http://localhost:5000/api/status

# Train new model
curl -X POST http://localhost:5000/api/train
```

### Issue: High memory usage
```bash
# Reduce buffer size in config.py
BUFFER_SIZE = 500  # Instead of 1000
MAX_ALERTS = 5000  # Instead of 10000

# Enable aggressive cleanup
RETENTION_DAYS = 7
```

---

## Next Steps

### Explore More Features
- Read [API_DOCUMENTATION.md](API_DOCUMENTATION.md)
- Review [DEPLOYMENT.md](DEPLOYMENT.md) for production setup
- Check [README.md](README.md) for full documentation

### Integrate with Tools
- Send alerts to SIEM (Splunk, ELK)
- Create custom dashboards
- Set up automated responses
- Implement webhook notifications

### Optimize Detection
- Retrain model with your traffic data
- Adjust sensitivity thresholds
- Add custom threat rules
- Fine-tune feature extraction

### Deploy to Production
- Set up systemd service
- Configure SSL/TLS
- Implement API authentication
- Enable database backups
- Monitor system health

---

## Key Files

| File | Purpose |
|------|---------|
| `app_v2.py` | Main Flask application |
| `config.py` | Configuration and settings |
| `threat_detector.py` | ML model for threat detection |
| `database.py` | Alert and traffic persistence |
| `logger_config.py` | Logging system |
| `packet_capture.py` | Real network packet capture |
| `templates/index.html` | Web dashboard |

---

## Performance Tips

1. **For High-Volume Traffic**
   - Increase `BATCH_SIZE` in config.py
   - Use dedicated server (8GB+ RAM)
   - Enable database indexing

2. **For Low-Resource Systems**
   - Reduce `BUFFER_SIZE`
   - Decrease `MAX_ALERTS`
   - Run in simulation mode only

3. **For Better Accuracy**
   - Train on more data samples
   - Retrain periodically
   - Adjust `ANOMALY_THRESHOLD`

---

## Support

- Check logs: `logs/threat_detection.log`
- Test API: `curl http://localhost:5000/api/health`
- Review config: `config.py`
- Read documentation: `README.md`, `DEPLOYMENT.md`, `API_DOCUMENTATION.md`

---

**Ready to use! Open http://localhost:5000 in your browser.**
