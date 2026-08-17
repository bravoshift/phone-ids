# Phone IDS

A lightweight intrusion detection system built and tested entirely on an Android phone using Python and Termux.

The program monitors multiple TCP ports, records connection activity, and generates a high-severity alert when one source creates five connections within a ten-second window.

## Features

- Monitors ports 8080, 8081, 8888, and 9999 simultaneously
- Records source IP addresses and ports
- Detects rapid repeated connection attempts
- Generates high-severity connection-spike alerts
- Stores timestamped events as JSON Lines
- Runs without root access or external Python packages
- Stops cleanly with Ctrl+C

## How It Works

Each monitored port runs in a separate Python thread. When a connection arrives, the IDS records the event and tracks recent activity from the source IP.

If the same source reaches five connection attempts within ten seconds, the system generates a `CONNECTION_SPIKE` alert with `HIGH` severity.

## Requirements

- Python 3
- Android with Termux, Linux, macOS, or Windows
- No third-party Python libraries required

## Run the IDS

```bash
python ids.py
PHONE IDS — Lightweight Intrusion Detection
[LISTENING] Port 8080
[LISTENING] Port 8081
[LISTENING] Port 8888
[LISTENING] Port 9999
[READY] Monitoring connection activity
```

## Safe Local Test

With the IDS running, connect repeatedly to one of its monitored ports on your own device:

```text
http://127.0.0.1:8080
```

Five connections within ten seconds produce an alert:

```text
[ALERT] Suspicious activity from 127.0.0.1
        5 attempts in 10 seconds
```

## Event Evidence

Events are written to `ids_events.jsonl` with UTC timestamps:

```json
{
  "type": "CONNECTION_SPIKE",
  "source_ip": "127.0.0.1",
  "attempts": 5,
  "ports": [8080],
  "severity": "HIGH"
}
```

Runtime logs are excluded from the repository to avoid publishing local network information.

## Project Files

- `ids.py` — intrusion detection program
- `.gitignore` — excludes runtime evidence and Python cache files
- `README.md` — project documentation

## Limitations

This is an educational, connection-based IDS rather than a full packet-inspection system. It detects activity directed at its listening ports but does not capture all device traffic. Full packet capture on Android normally requires additional privileges or a VPN-based capture method.

## Skills Demonstrated

- Python socket programming
- Multithreading
- Detection thresholds and time windows
- Structured JSON security logging
- Network monitoring concepts
- Defensive security testing

## Ethical Use

Use this project only on devices and networks you own or have explicit permission to test.
