"""Real test of the gateway. It works in a temporary copy, makes its own certificates, starts the gateway and attacks it.
Run:  python tests/test_zero_trust.py      The result table goes to docs/test_results.md"""
import http.client, json, os, re, shutil, ssl, subprocess, sys, tempfile, time
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
T = Path(tempfile.mkdtemp()) / "zt"
shutil.copytree(HERE, T, ignore=shutil.ignore_patterns(".git", "venv", "*.key", "*.crt", "*.pem", "*.log", "risk_state.json", "chain_state.json", "devices.json", "__pycache__"))
app = T / "gateway" / "app.py"
text = app.read_text(encoding="utf-8-sig")
app.write_text(text.replace("8443", "18443"), encoding="utf-8")
py = lambda *a: subprocess.run([sys.executable, "-W", "ignore", *map(str, a)], cwd=T, capture_output=True, text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
rows = []

def check(attack, expected, good, got):
    rows.append((attack, expected, got, good))
    print("PASS" if good else "FAIL", "|", attack, "|", got)

def ask(cert, path, folder=None):
    folder = folder or T / "certs" / "devices"
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.load_verify_locations(T / "ca" / "ca_cert.pem")
    c.check_hostname = False                                    # the gateway certificate has no host name, it is a lab on one computer
    if cert:
        c.load_cert_chain(folder / f"{cert}.crt", folder / f"{cert}.key")
    h = http.client.HTTPSConnection("127.0.0.1", 18443, context=c, timeout=8)
    try:
        h.request("GET", path)
        r = h.getresponse()
        return r.status, json.loads(r.read())["reason"]
    except (ssl.SSLError, OSError, http.client.HTTPException) as e:
        return 0, type(e).__name__
    finally:
        h.close()

py("ca/generate_ca.py")
for n, kind, trust in (("gateway", "gateway-admin", 1.0), ("sensor-01", "sensor", .7), ("sensor-02", "sensor", .7), ("actuator-01", "actuator", .9), ("sensor-low", "sensor", .3), ("sensor-stolen", "sensor", .7)):
    py("ca/issue_device_cert.py", n, kind, trust)
py("policy_engine/revoke.py", "sensor-stolen")
# an attacker makes his own authority and a certificate with a good name
F = T.parent / "fake"
shutil.copytree(T / "ca", F / "ca", ignore=shutil.ignore_patterns("*.pem"))
subprocess.run([sys.executable, "-W", "ignore", "ca/generate_ca.py"], cwd=F, capture_output=True)
subprocess.run([sys.executable, "-W", "ignore", "ca/issue_device_cert.py", "sensor-01", "sensor", "0.99"], cwd=F, capture_output=True)

log = open(T.parent / "gateway.txt", "w")
gw = subprocess.Popen([sys.executable, "-u", str(app)], cwd=T, stdout=log, stderr=log)
time.sleep(2)
try:
    s, r = ask(None, "/telemetry");                       check("Device without a certificate", "refused in the TLS handshake", s == 0, "refused, no answer" if s == 0 else f"{s} {r}")
    s, r = ask("sensor-01", "/telemetry", F / "certs" / "devices"); check("Right name, certificate from a false authority", "refused in the TLS handshake", s == 0, "refused, no answer" if s == 0 else f"{s} {r}")
    s, r = ask("sensor-01", "/telemetry");                check("Good sensor reads /telemetry", "200", s == 200, f"{s}, {r}")
    s, r = ask("sensor-01", "/admin/config");             check("Good sensor asks for /admin/config", "403", s == 403, f"{s}, {r}")
    s, r = ask("sensor-low", "/telemetry");               check("Sensor with a low trust score", "403", s == 403, f"{s}, {r}")
    s, r = ask("sensor-stolen", "/telemetry");            check("Stolen device, already revoked", "403", s == 403, f"{s}, {r}")
    s, r = ask("sensor-01", "/unknown");                  check("Address without a rule", "403", s == 403, f"{s}, {r}")
    a = [ask("sensor-02", "/telemetry") for _ in range(8)]
    codes = [x[0] for x in a]
    check("Flood: 8 requests in a row", "4 pass, then blocked, then revoked", codes == [200] * 4 + [403] * 4 and "auto-revoked" in a[6][1], " ".join(map(str, codes)) + ", request 7 revoked the device")
    time.sleep(10.5)
    s, r = ask("sensor-02", "/telemetry");                check("The same device after 10 seconds", "403, still revoked", s == 403, f"{s}, still revoked")
finally:
    gw.terminate(); gw.wait(); log.close()

L, S = T / "logs" / "audit.log", py("verify_audit_chain.py")
n = len(L.read_text(encoding="utf-8").splitlines())
check("Evidence log after all requests", "chain is good", S.returncode == 0, f"{n} lines, chain is good")
good = L.read_text(encoding="utf-8")
L.write_text(good.replace('"DENY"', '"ALLOW"', 1), encoding="utf-8")
S = py("verify_audit_chain.py"); check("Somebody changes one DENY to ALLOW", "detected", S.returncode == 1, S.stdout.strip())
L.write_text("\n".join(good.splitlines()[:-2]) + "\n", encoding="utf-8")
S = py("verify_audit_chain.py"); check("Somebody cuts the last 2 lines", "detected", S.returncode == 1, S.stdout.strip())

ok = sum(r[3] for r in rows)
md = ["# Test results", "", f"{ok} of {len(rows)} tests passed. Python {sys.version.split()[0]}, {sys.platform}, gateway and devices on one computer.", "", "| Test | Expected | Measured | Result |", "|---|---|---|---|"]
md += [f"| {a} | {b} | {c} | {'pass' if d else 'FAIL'} |" for a, b, c, d in rows]
(HERE / "docs").mkdir(exist_ok=True)
(HERE / "docs" / "test_results.md").write_text("\n".join(md) + "\n", encoding="utf-8")
shutil.rmtree(T.parent, ignore_errors=True)
print(f"{ok} of {len(rows)} passed")
sys.exit(ok != len(rows))
