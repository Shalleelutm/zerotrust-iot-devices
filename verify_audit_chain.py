import json, hashlib, os, sys

BASE = os.path.dirname(os.path.abspath(__file__))
AUDIT_LOG = os.path.join(BASE, "logs", "audit.log")
CHAIN_STATE = os.path.join(BASE, "policies", "chain_state.json")

def verify():
    if not os.path.exists(AUDIT_LOG):
        print("No audit.log found.")
        return not os.path.exists(CHAIN_STATE)
    expected_prev = "0" * 64
    with open(AUDIT_LOG, encoding="utf-8-sig") as f:
        lines = [l for l in f if l.strip()]

    for i, line in enumerate(lines, 1):
        entry = json.loads(line)
        claimed_hash = entry.pop("entry_hash", None)
        recomputed = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()

        if entry.get("prev_hash") != expected_prev:
            print(f"TAMPERING DETECTED at line {i}: prev_hash link broken")
            return False
        if claimed_hash != recomputed:
            print(f"TAMPERING DETECTED at line {i}: entry_hash does not match content")
            return False
        expected_prev = claimed_hash

    # the last hash is also kept outside the log. Without this check, somebody could cut the last lines
    if os.path.exists(CHAIN_STATE):
        with open(CHAIN_STATE, encoding="utf-8-sig") as f:
            if json.load(f).get("last_hash") != expected_prev:
                print("TAMPERING DETECTED: the last lines of the log are missing")
                return False

    print(f"Chain verified OK — {len(lines)} entries, no tampering detected.")
    return True

if __name__ == "__main__":
    sys.exit(0 if verify() else 1)
