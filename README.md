# 🛡️ Security Anomaly Detection Monitoring System

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)
![Prometheus](https://img.shields.io/badge/Prometheus-2.51-orange?logo=prometheus)
![Grafana](https://img.shields.io/badge/Grafana-10.4-yellow?logo=grafana)
![Docker](https://img.shields.io/badge/Docker-Compose-blue?logo=docker)
![License](https://img.shields.io/badge/License-MIT-green)

A **production-style cloud security observability pipeline** that simulates real infrastructure metrics and automatically detects security attack scenarios using Prometheus and Grafana.

Built as an InfoSec SRE project demonstrating end-to-end monitoring, alerting, and anomaly detection.

---

## 🏗️ Architecture

```
┌─────────────────────────┐
│  Python Metric Exporter │  ← Simulates cloud infra + 4 attack types
│       port :8000        │    Exposes metrics in Prometheus format
└────────────┬────────────┘
             │  scrape every 10s
┌────────────▼────────────┐
│      Prometheus         │  ← Time-series storage + alert evaluation
│       port :9090        │    10 production-grade alert rules
└────────────┬────────────┘
             │  query
┌────────────▼────────────┐
│        Grafana          │  ← 13-panel security dashboard
│       port :3000        │    Real-time threat visualization
└─────────────────────────┘
        All running in Docker via docker-compose
```

---

## ⚔️ Simulated Attack Scenarios

The system auto-triggers 4 real-world attack types every ~2 minutes:

| Attack | Detection Method | Affected Instance |
|---|---|---|
| 🔴 **Credential Stuffing** | Failed login rate > 5/sec from 80+ IPs | web-server-01 |
| 🔴 **Data Exfiltration** | Egress anomaly score > 0.70, network 15-25x spike | db-server-01 |
| 🟠 **Port Scanning** | Binary scan detection flag | 203.0.113.42 |
| 🟠 **Privilege Escalation** | Escalation counter rate > 0 | all instances |

---

## 📊 Metrics Tracked

### Infrastructure
| Metric | Description |
|---|---|
| `cloud_cpu_usage_percent` | CPU % per server + region |
| `cloud_memory_usage_percent` | Memory % per server |
| `cloud_network_in/out_bytes` | Network ingress/egress bytes/sec |
| `cloud_disk_io_ops` | Disk I/O operations/sec |

### Security
| Metric | Description |
|---|---|
| `security_threat_score` | Compound threat score 0–100 |
| `security_data_egress_anomaly_score` | Anomaly score 0–1 for data egress |
| `security_failed_login_total` | Failed logins by source IP |
| `security_port_scan_detected` | Port scan binary flag |
| `security_privilege_escalation_total` | Escalation attempt counter |
| `security_active_sessions` | Active sessions per service |

### SLO
| Metric | Description |
|---|---|
| `slo_service_uptime_percent` | Service uptime % |
| `slo_request_latency_seconds` | p50/p95/p99 latency histogram |
| `slo_error_rate_percent` | HTTP error rate % |
| `slo_error_budget_remaining_percent` | Error budget remaining % |

---

## 🚨 Alert Rules (10 total)

| Alert | Condition | Severity |
|---|---|---|
| CredentialStuffingAttack | Failed login rate > 5/sec for 20s | 🔴 Critical |
| HighThreatScore | Threat score > 50 for 15s | 🔴 Critical |
| DataExfiltrationAnomaly | Egress anomaly > 0.7 | 🔴 Critical |
| PortScanDetected | Scan flag = 1 | 🟠 Warning |
| PrivilegeEscalationAttempt | Rate > 0 | 🔴 Critical |
| SessionSpike | Sessions > 400 | 🟠 Warning |
| HighCPUUsage | CPU > 85% for 30s | 🟠 Warning |
| NetworkEgressSpike | Egress > 30MB/s | 🟠 Warning |
| ErrorBudgetBurning | Budget < 50% | 🟠 Warning |
| ServiceErrorRateHigh | Error rate > 10% | 🔴 Critical |

---

## 🚀 Quick Start

### Prerequisites
- Docker Desktop installed and running

### Run in 3 steps

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/security-monitoring.git
cd security-monitoring

# 2. Start the stack
docker-compose up --build

# 3. Open Grafana
# URL:      http://localhost:3000
# Username: admin
# Password: securepassword123
```

### Other URLs
- **Prometheus**: http://localhost:9090
- **Alert Rules**: http://localhost:9090/alerts
- **Raw Metrics**: http://localhost:8000/metrics

---

## 📁 Project Structure

```
security-monitoring/
├── docker-compose.yml
├── exporter/
│   ├── exporter.py        # Python metrics simulator + attack engine
│   ├── Dockerfile
│   └── requirements.txt
├── prometheus/
│   ├── prometheus.yml     # Scrape config
│   └── alert_rules.yml    # 10 alert rules
└── grafana/
    ├── provisioning/
    └── dashboards/
        └── security_dashboard.json
```

---

## 🛠️ Tech Stack

| Tool | Version | Purpose |
|---|---|---|
| Python | 3.11 | Metric simulation & export |
| Prometheus | 2.51.0 | Time-series storage & alerting |
| Grafana | 10.4.0 | Visualization & dashboards |
| Docker Compose | v2 | Container orchestration |

---

*Built as an InfoSec SRE intern project — demonstrating Prometheus, Grafana, Docker, and security observability.*
