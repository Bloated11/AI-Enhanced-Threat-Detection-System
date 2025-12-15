Write-Host "========================================================================"
Write-Host "THREAT DETECTION SYSTEM - QUICK TEST"
Write-Host "========================================================================"

cd "C:\Users\manoj\OneDrive\Desktop\SEC"

Write-Host ""
Write-Host "[1] Testing Python import..."
python -c "from data_generator import SyntheticNetworkDataGenerator; print('OK - Data Generator imported')" 2>&1
if ($LASTEXITCODE -eq 0) { Write-Host "✅ Import successful" }

Write-Host ""
Write-Host "[2] Starting Flask application..."
Write-Host "Running: python app_v2.py"
Write-Host ""

Start-Process python -ArgumentList "app_v2.py" -NoNewWindow -RedirectStandardOutput "app.log" -RedirectStandardError "app_error.log"

Write-Host "✅ Flask server starting on http://localhost:5000"
Write-Host ""
Write-Host "Waiting for server to start..."
Start-Sleep -Seconds 3

Write-Host ""
Write-Host "[3] Testing API endpoints..."

Write-Host ""
Write-Host "Testing: GET /api/health"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/health" -Method GET -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Response: $(($content | ConvertTo-Json) -replace "`n", " ")"
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "[4] Training model..."
Write-Host "Testing: POST /api/train"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/train" -Method POST -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 202) {
    Write-Host "✅ Status: 202 Accepted"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Response: $($content | ConvertTo-Json | ConvertTo-Json -Depth 1)"
} else {
    Write-Host "❌ Failed: Status $($response.StatusCode)"
}

Write-Host ""
Write-Host "Waiting for model training to complete..."
Start-Sleep -Seconds 5

Write-Host ""
Write-Host "[5] Checking status..."
Write-Host "Testing: GET /api/status"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/status" -Method GET -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Training Complete: $($content.training_complete)"
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "[6] Getting statistics..."
Write-Host "Testing: GET /api/statistics"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/statistics" -Method GET -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Detection Accuracy: $($content.detection_accuracy)"
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "[7] Starting simulation..."
Write-Host "Testing: POST /api/simulation/start"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/simulation/start" -Method POST -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "Waiting 10 seconds for simulation to generate traffic..."
Start-Sleep -Seconds 10

Write-Host ""
Write-Host "[8] Getting alerts..."
Write-Host "Testing: GET /api/alerts?limit=5"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/alerts?limit=5" -Method GET -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Alerts found: $($content.count)"
    if ($content.count -gt 0) {
        Write-Host "First alert severity: $($content.alerts[0].severity)"
    }
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "[9] Getting top malicious IPs..."
Write-Host "Testing: GET /api/alerts/top-ips"
$response = Invoke-WebRequest -Uri "http://localhost:5000/api/alerts/top-ips" -Method GET -ErrorAction SilentlyContinue
if ($response.StatusCode -eq 200) {
    Write-Host "✅ Status: 200 OK"
    $content = $response.Content | ConvertFrom-Json
    Write-Host "Top IPs count: $($content.count)"
} else {
    Write-Host "❌ Failed"
}

Write-Host ""
Write-Host "========================================================================"
Write-Host "✅ ALL TESTS COMPLETED"
Write-Host "========================================================================"
Write-Host ""
Write-Host "📊 Dashboard: http://localhost:5000"
Write-Host ""
Write-Host "Application log: app.log"
Write-Host "Error log: app_error.log"
Write-Host ""
Write-Host "To stop the server, run: Stop-Process -Name python"
Write-Host ""
