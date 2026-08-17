import json
import socket
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

PORTS = [8080, 8081, 8888, 9999]
WINDOW_SECONDS = 10
ALERT_THRESHOLD = 5
LOG_FILE = "ids_events.jsonl"

activity = defaultdict(deque)
lock = threading.Lock()


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def write_event(event):
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(json.dumps(event) + "\n")


def analyze(source_ip, port):
    now = time.time()

    with lock:
        attempts = activity[source_ip]
        attempts.append((now, port))

        while attempts and now - attempts[0][0] > WINDOW_SECONDS:
            attempts.popleft()

        recent_ports = {attempt[1] for attempt in attempts}

        if len(attempts) >= ALERT_THRESHOLD:
            alert = {
                "timestamp": timestamp(),
                "type": "CONNECTION_SPIKE",
                "source_ip": source_ip,
                "attempts": len(attempts),
                "ports": sorted(recent_ports),
                "severity": "HIGH"
            }

            print(f"\n[ALERT] Suspicious activity from {source_ip}")
            print(f"        {len(attempts)} attempts in {WINDOW_SECONDS} seconds")
            write_event(alert)
            attempts.clear()


def monitor_port(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen()

    print(f"[LISTENING] Port {port}")

    while True:
        connection, address = server.accept()
        source_ip = address[0]

        event = {
            "timestamp": timestamp(),
            "type": "CONNECTION",
            "source_ip": source_ip,
            "source_port": address[1],
            "destination_port": port
        }

        print(f"[EVENT] {source_ip} connected to port {port}")
        write_event(event)
        analyze(source_ip, port)
        connection.close()


print("=" * 46)
print("PHONE IDS — Lightweight Intrusion Detection")
print("=" * 46)

for monitored_port in PORTS:
    thread = threading.Thread(
        target=monitor_port,
        args=(monitored_port,),
        daemon=True
    )
    thread.start()

print("[READY] Monitoring connection activity")
print("[INFO] Press Ctrl+C to stop")

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\n[STOPPED] IDS monitoring ended")
