# Tamper-Evident Logging System

A secure audit logging system using **SHA-256 hash chaining** to detect any modification, deletion, or reordering of log entries — similar to blockchain data structures and real-world audit logging systems.

## How It Works

Each log entry stores:
- Sequence number, timestamp, event type, description, user
- `prev_hash` — SHA-256 hash of the previous entry
- `entry_hash` — SHA-256 hash of all the above fields

Any tampering breaks the chain and is detected instantly.

## Features

- Detects **entry modification** (hash mismatch)
- Detects **entry deletion** (broken chain link + sequence violation)
- Detects **entry reordering** (sequence number mismatch)
- Pinpoints the **exact entry** where tampering occurred
- Append-only NDJSON storage
- Zero external dependencies (Python standard library only)

## Usage

```bash
python3 tamper_log.py
```

The built-in demo:
1. Adds 6 log entries (logins, transactions, alerts)
2. Verifies the clean chain → **INTACT**
3. Simulates modification of entry #3 → **TAMPERED detected**
4. Simulates deletion of entry #2 → **Chain break detected**

## Sample Output

```
[*] Verifying integrity (after tampering)...
============================================================
  INTEGRITY VERIFICATION REPORT
============================================================
  Total entries : 6
  Status        : TAMPERED
  Tampered at   : Entry #3
  Issues:
    ✗ Entry #3: hash mismatch (stored=34e5f4c4... computed=b4692e5f...)
============================================================
```

## Requirements

- Python 3.8+
- No external libraries

## Design

| Component | Detail |
|-----------|--------|
| Hash algorithm | SHA-256 |
| Storage format | NDJSON (newline-delimited JSON) |
| Write mode | Append-only |
| Serialization | `json.dumps` with `sort_keys=True` for canonical form |
| Genesis block | 64-character zero string as initial `prev_hash` |

## Event Types Supported

`LOGIN_ATTEMPT`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `USER_ACTIVITY`, `TRANSACTION`, `SYSTEM_EVENT`, `SECURITY_ALERT`
