import json, os, hashlib, datetime

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT_LOG = os.path.join(BASE, "logs", "audit.log")
CHAIN_STATE = os.path.join(BASE, "policies", "chain_state.json")

def _last_hash():
    if os.path.exists(CHAIN_STATE):
        with open(CHAIN_STATE, encoding="utf-8-sig") as f:
            try:
                return json.load(f).get("last_hash", "0" * 64)
            except Exception:
                return "0" * 64
    return "0" * 64

def log_decision(device_id, resource, allowed, reason):
    prev_hash = _last_hash()
    entry = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "device_id": device_id,
        "resource": resource,
        "decision": "ALLOW" if allowed else "DENY",
        "reason": reason,
        "prev_hash": prev_hash,
    }
    entry_hash = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
    entry["entry_hash"] = entry_hash

    os.makedirs(os.path.dirname(AUDIT_LOG), exist_ok=True)
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")

    os.makedirs(os.path.dirname(CHAIN_STATE), exist_ok=True)
    with open(CHAIN_STATE, "w") as f:
        json.dump({"last_hash": entry_hash}, f)

    print(f"[{entry['decision']}] {device_id} -> {resource} :: {reason}", flush=True)
