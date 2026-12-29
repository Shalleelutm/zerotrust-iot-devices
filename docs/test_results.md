# Test results

12 of 12 tests passed. Python 3.12.10, win32, gateway and devices on one computer.

| Test | Expected | Measured | Result |
|---|---|---|---|
| Device without a certificate | refused in the TLS handshake | refused, no answer | pass |
| Right name, certificate from a false authority | refused in the TLS handshake | refused, no answer | pass |
| Good sensor reads /telemetry | 200 | 200, access granted: identity verified, policy satisfied, least privilege enforced | pass |
| Good sensor asks for /admin/config | 403 | 403, device type 'sensor' not permitted for /admin/config | pass |
| Sensor with a low trust score | 403 | 403, trust score 0.3 below required 0.5 | pass |
| Stolen device, already revoked | 403 | 403, device certificate revoked (assume breach triggered) | pass |
| Address without a rule | 403 | 403, no matching policy rule (default deny) | pass |
| Flood: 8 requests in a row | 4 pass, then blocked, then revoked | 200 200 200 200 403 403 403 403, request 7 revoked the device | pass |
| The same device after 10 seconds | 403, still revoked | 403, still revoked | pass |
| Evidence log after all requests | chain is good | 14 lines, chain is good | pass |
| Somebody changes one DENY to ALLOW | detected | TAMPERING DETECTED at line 2: entry_hash does not match content | pass |
| Somebody cuts the last 2 lines | detected | TAMPERING DETECTED: the last lines of the log are missing | pass |
