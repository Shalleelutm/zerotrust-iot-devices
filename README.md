# Zero Trust for IoT Devices

A software-only Zero Trust gateway for IoT-style devices. It follows four main ideas of
NIST SP 800-207, and an automatic test attacks it in 12 ways. I also tested attack tools
against my own fake company with an Active Directory domain.

## Architecture
![architecture](docs/architecture.png)

## What it proves
| Idea | Proof |
|---|---|
| Verify Explicitly | mTLS handshake rejection for devices with no certificate |
| Least Privilege | Resource-level deny for mismatched device type |
| Assume Breach | Instant deny on a revoked device certificate |
| Continuous Verification | Adaptive risk engine degrades trust on burst traffic in a 10s sliding window |

## Advanced features
- **Self-healing auto-containment** — 3 consecutive anomaly strikes auto-revokes a device's
  certificate with no human in the loop (`policy_engine/risk_engine.py`).
- **Tamper-evident audit log** — every decision is SHA-256 hash-chained
  (`gateway/audit_chain.py`, verified by `verify_audit_chain.py`).

## Test results
`tests/test_zero_trust.py` makes its own certificates in a temporary folder, starts the gateway
and attacks it. All 12 tests pass, on my computer and in GitHub Actions at every push.
The measured table is in [docs/test_results.md](docs/test_results.md).

Limits: gateway and devices run on one computer, the log does not record connections that TLS
already refused, and the last hash is stored on the same disk as the log.

## Attack simulation
![attack test](docs/attack_chain.png)

A Samba4 AD DC (`ACMEFAKECORP.LOCAL`, 5 departments, 13 users) was provisioned inside an
isolated Kali Linux VM and tested with `nmap`, `smbclient` and `netexec`. No real hardware, no cloud subscription, no Docker — everything
is reproducible from PowerShell.

## Running it
```powershell
python -m venv venv; .\venv\Scripts\pip.exe install -r requirements.txt
.\venv\Scripts\python.exe tests\test_zero_trust.py
.\venv\Scripts\python.exe ca\generate_ca.py
.\venv\Scripts\python.exe ca\issue_device_cert.py gateway gateway-admin 1.0
.\venv\Scripts\python.exe ca\issue_device_cert.py sensor-01 sensor 0.7
.\venv\Scripts\python.exe gateway\app.py
# in a second window
.\venv\Scripts\python.exe devices\device_sim.py sensor-01 /telemetry
.\venv\Scripts\python.exe verify_audit_chain.py
```

## Author
Shalleel Mohamud — BSc (Hons) Computer Science with Network Security, University of
Technology, Mauritius (UTM)
