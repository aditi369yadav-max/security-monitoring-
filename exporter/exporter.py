"""
Security Monitoring Exporter
Simulates cloud infrastructure metrics + security anomaly scenarios
Exposes metrics in Prometheus format on port 8000
"""

import time
import random
import math
import threading
from datetime import datetime
from prometheus_client import start_http_server, Gauge, Counter, Histogram, Info

# ─────────────────────────────────────────
#  METRIC DEFINITIONS
# ─────────────────────────────────────────

# Infrastructure Metrics
cpu_usage = Gauge('cloud_cpu_usage_percent', 'CPU usage percent', ['server', 'region'])
memory_usage = Gauge('cloud_memory_usage_percent', 'Memory usage percent', ['server', 'region'])
network_in = Gauge('cloud_network_in_bytes', 'Network ingress bytes/sec', ['server', 'region'])
network_out = Gauge('cloud_network_out_bytes', 'Network egress bytes/sec', ['server', 'region'])
disk_io = Gauge('cloud_disk_io_ops', 'Disk IO operations/sec', ['server', 'region'])

# Security Metrics
failed_logins = Counter('security_failed_login_total', 'Failed login attempts', ['source_ip', 'service'])
api_calls = Counter('security_api_calls_total', 'API calls made', ['api_key', 'endpoint'])
data_egress_anomaly = Gauge('security_data_egress_anomaly_score', 'Anomaly score for data egress (0-1)', ['server'])
threat_score = Gauge('security_threat_score', 'Overall threat score (0-100)', ['server'])
active_sessions = Gauge('security_active_sessions', 'Active user sessions', ['service'])
privilege_escalations = Counter('security_privilege_escalation_total', 'Privilege escalation attempts', ['user', 'resource'])
port_scan_detected = Gauge('security_port_scan_detected', '1 if port scan detected, 0 otherwise', ['source_ip'])

# SLO Metrics
service_uptime = Gauge('slo_service_uptime_percent', 'Service uptime %', ['service'])
request_latency = Histogram('slo_request_latency_seconds', 'Request latency', ['service'],
                             buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0])
error_rate = Gauge('slo_error_rate_percent', 'HTTP error rate %', ['service'])
error_budget_remaining = Gauge('slo_error_budget_remaining_percent', 'Error budget remaining %', ['service'])

# System info
exporter_info = Info('security_exporter', 'Security monitoring exporter info')

# ─────────────────────────────────────────
#  SIMULATION STATE
# ─────────────────────────────────────────

INSTANCES = ['web-server-01', 'db-server-01', 'api-server-01', 'cache-server-01']
REGIONS = {'web-server-01': 'us-east-1', 'db-server-01': 'us-west-2',
           'api-server-01': 'eu-central-1', 'cache-server-01': 'ap-south-1'}
SERVICES = ['auth-service', 'data-api', 'storage-service', 'identity-manager']

# Attack simulation state
attack_active = {
    'credential_stuffing': False,
    'data_exfil': False,
    'port_scan': False,
    'privilege_escalation': False,
}
attack_timers = {}

# Baseline states per instance
baselines = {
    inst: {
        'cpu': random.uniform(20, 45),
        'memory': random.uniform(40, 65),
        'net_in': random.uniform(1e6, 5e6),
        'net_out': random.uniform(0.5e6, 3e6),
        'disk': random.uniform(100, 400),
    }
    for inst in INSTANCES
}

# ─────────────────────────────────────────
#  HELPER FUNCTIONS
# ─────────────────────────────────────────

def jitter(value, pct=0.05):
    """Add small random noise to simulate real metrics."""
    return value * (1 + random.uniform(-pct, pct))

def sine_wave(period_seconds=300, amplitude=1.0, offset=0.0):
    """Simulate periodic patterns (e.g., daytime traffic)."""
    t = time.time()
    return offset + amplitude * math.sin(2 * math.pi * t / period_seconds)

def maybe_trigger_attack():
    """Randomly trigger attack scenarios every ~2 minutes."""
    now = time.time()
    for attack_type in attack_active:
        # If not active and cooldown passed, maybe start
        last = attack_timers.get(attack_type, 0)
        if not attack_active[attack_type] and (now - last) > 120:
            if random.random() < 0.02:  # 2% chance per tick = attack every ~1-2 min
                attack_active[attack_type] = True
                attack_timers[attack_type] = now
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️  ATTACK STARTED: {attack_type}")
        # Auto-stop attack after 30-60 seconds
        elif attack_active[attack_type] and (now - last) > random.uniform(30, 60):
            attack_active[attack_type] = False
            print(f"[{datetime.now().strftime('%H:%M:%S')}] ✅  Attack ended: {attack_type}")

# ─────────────────────────────────────────
#  METRIC UPDATE FUNCTIONS
# ─────────────────────────────────────────

def update_infrastructure_metrics():
    for inst in INSTANCES:
        region = REGIONS[inst]
        base = baselines[inst]

        # Add sine wave for realistic day/night pattern + noise
        cpu = jitter(base['cpu'] + sine_wave(300, 15, 0), 0.03)
        mem = jitter(base['memory'] + sine_wave(600, 8, 0), 0.02)
        net_i = jitter(base['net_in'] * (1 + sine_wave(180, 0.3, 0.5)), 0.05)
        net_o = jitter(base['net_out'] * (1 + sine_wave(180, 0.2, 0.3)), 0.05)
        disk = jitter(base['disk'] + sine_wave(120, 50, 0), 0.04)

        # Data exfil attack: massive spike in network out
        if attack_active['data_exfil'] and inst == 'db-server-01':
            net_o *= random.uniform(15, 25)
            cpu = min(95, cpu * 1.4)

        # Credential stuffing: CPU spike on auth/web
        if attack_active['credential_stuffing'] and inst == 'web-server-01':
            cpu = min(95, cpu * random.uniform(1.8, 2.5))
            net_i *= random.uniform(3, 6)

        cpu_usage.labels(server=inst, region=region).set(max(0, min(100, cpu)))
        memory_usage.labels(server=inst, region=region).set(max(0, min(100, mem)))
        network_in.labels(server=inst, region=region).set(max(0, net_i))
        network_out.labels(server=inst, region=region).set(max(0, net_o))
        disk_io.labels(server=inst, region=region).set(max(0, disk))

def update_security_metrics():
    # Normal baseline: small number of failed logins
    normal_ips = [f'10.0.{random.randint(1,50)}.{random.randint(1,254)}' for _ in range(2)]
    for ip in normal_ips:
        if random.random() < 0.3:
            failed_logins.labels(source_ip=ip, service='auth-service').inc(random.randint(1, 3))

    # Credential stuffing attack: burst of failures from many IPs
    if attack_active['credential_stuffing']:
        attacker_ips = [f'185.{random.randint(100,200)}.{random.randint(1,254)}.{random.randint(1,254)}' for _ in range(random.randint(5, 15))]
        for ip in attacker_ips:
            failed_logins.labels(source_ip=ip, service='auth-service').inc(random.randint(10, 50))

    # Port scan
    scan_ip = '203.0.113.42'
    if attack_active['port_scan']:
        port_scan_detected.labels(source_ip=scan_ip).set(1)
    else:
        port_scan_detected.labels(source_ip=scan_ip).set(0)

    # Privilege escalation
    if attack_active['privilege_escalation']:
        users = [f'svc-account-{random.randint(1,5)}' for _ in range(random.randint(1, 3))]
        for user in users:
            privilege_escalations.labels(user=user, resource='admin-role').inc(1)

    # Data egress anomaly score
    for inst in INSTANCES:
        score = 0.05  # baseline normal
        if attack_active['data_exfil'] and inst == 'db-server-01':
            score = random.uniform(0.75, 0.98)
        elif random.random() < 0.05:
            score = random.uniform(0.15, 0.35)  # occasional minor anomaly
        data_egress_anomaly.labels(server=inst).set(score)

    # Active sessions
    for svc in SERVICES:
        base_sessions = {'auth-service': 120, 'data-api': 85, 'storage-service': 45, 'identity-manager': 30}
        sessions = jitter(base_sessions.get(svc, 50), 0.1)
        if attack_active['credential_stuffing'] and svc == 'auth-service':
            sessions += random.randint(200, 500)
        active_sessions.labels(service=svc).set(max(0, sessions))

def update_threat_scores():
    for inst in INSTANCES:
        score = 5.0  # baseline low threat

        # Compound scoring based on active attacks
        if attack_active['credential_stuffing'] and inst == 'web-server-01':
            score += random.uniform(40, 65)
        if attack_active['data_exfil'] and inst == 'db-server-01':
            score += random.uniform(55, 80)
        if attack_active['port_scan']:
            score += random.uniform(20, 35)
        if attack_active['privilege_escalation']:
            score += random.uniform(30, 50)

        score = min(100, score + random.uniform(-2, 2))
        threat_score.labels(server=inst).set(max(0, score))

def update_slo_metrics():
    slo_targets = {
        'auth-service':      {'uptime': 99.9, 'latency_p99': 0.2, 'error_budget': 100.0},
        'data-api':          {'uptime': 99.5, 'latency_p99': 0.5, 'error_budget': 100.0},
        'storage-service':   {'uptime': 99.0, 'latency_p99': 1.0, 'error_budget': 100.0},
        'identity-manager':  {'uptime': 99.9, 'latency_p99': 0.1, 'error_budget': 100.0},
    }

    for svc, targets in slo_targets.items():
        # Simulate uptime with occasional dips
        uptime = jitter(targets['uptime'], 0.001)
        err = max(0, jitter(0.5, 0.5))  # ~0.5% error rate baseline

        # Attacks degrade SLOs
        if attack_active['credential_stuffing'] and svc == 'auth-service':
            uptime -= random.uniform(0.1, 0.5)
            err += random.uniform(5, 15)

        if attack_active['data_exfil'] and svc == 'data-api':
            err += random.uniform(2, 8)

        # Error budget burns down when error rate is high
        budget = max(0, targets['error_budget'] - (err * random.uniform(0.5, 2)))

        service_uptime.labels(service=svc).set(min(100, max(0, uptime)))
        error_rate.labels(service=svc).set(min(100, err))
        error_budget_remaining.labels(service=svc).set(budget)

        # Record latency samples
        base_lat = targets['latency_p99'] / 3
        for _ in range(random.randint(3, 8)):
            lat = abs(random.gauss(base_lat, base_lat * 0.3))
            if attack_active['credential_stuffing'] and svc == 'auth-service':
                lat *= random.uniform(3, 8)
            request_latency.labels(service=svc).observe(lat)

# ─────────────────────────────────────────
#  MAIN LOOP
# ─────────────────────────────────────────

def collect_metrics():
    """Main collection loop — runs every 5 seconds."""
    exporter_info.info({
        'version': '1.0.0',
        'project': 'Security Anomaly Detection - InfoSec SRE',
        'author': 'Rubrik Intern Project'
    })
    print(f"[{datetime.now().strftime('%H:%M:%S')}] 🚀 Security Monitoring Exporter started on :8000/metrics")
    print(f"[{datetime.now().strftime('%H:%M:%S')}] 📊 Simulating: {len(INSTANCES)} instances, {len(SERVICES)} services")
    print(f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️  Attacks will auto-trigger randomly every ~2 minutes\n")

    while True:
        try:
            maybe_trigger_attack()
            update_infrastructure_metrics()
            update_security_metrics()
            update_threat_scores()
            update_slo_metrics()
        except Exception as e:
            print(f"[ERROR] {e}")
        time.sleep(5)

if __name__ == '__main__':
    start_http_server(8000)
    collect_metrics()