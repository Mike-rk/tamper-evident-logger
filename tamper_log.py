#!/usr/bin/env python3
"""
Tamper-Evident Logging System
Uses SHA-256 hash chaining (blockchain-style) to detect any modification,
deletion, or reordering of log entries.
"""

import hashlib
import json
import time
import os
from datetime import datetime
from enum import Enum


class EventType(Enum):
    LOGIN_ATTEMPT = "LOGIN_ATTEMPT"
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    USER_ACTIVITY = "USER_ACTIVITY"
    TRANSACTION = "TRANSACTION"
    SYSTEM_EVENT = "SYSTEM_EVENT"
    SECURITY_ALERT = "SECURITY_ALERT"


class LogEntry:
    def __init__(self, sequence: int, event_type: str, description: str,
                 user: str, prev_hash: str):
        self.sequence = sequence
        self.timestamp = datetime.utcnow().isoformat() + "Z"
        self.event_type = event_type
        self.description = description
        self.user = user
        self.prev_hash = prev_hash
        self.entry_hash = self._compute_hash()

    def _compute_hash(self) -> str:
        data = {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "description": self.description,
            "user": self.user,
            "prev_hash": self.prev_hash,
        }
        raw = json.dumps(data, sort_keys=True)
        return hashlib.sha256(raw.encode()).hexdigest()

    def to_dict(self) -> dict:
        return {
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "description": self.description,
            "user": self.user,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "LogEntry":
        entry = cls.__new__(cls)
        entry.sequence = d["sequence"]
        entry.timestamp = d["timestamp"]
        entry.event_type = d["event_type"]
        entry.description = d["description"]
        entry.user = d["user"]
        entry.prev_hash = d["prev_hash"]
        entry.entry_hash = d["entry_hash"]
        return entry


class TamperEvidentLogger:
    GENESIS_HASH = "0" * 64  # genesis block sentinel

    def __init__(self, log_file: str = "secure_audit.log"):
        self.log_file = log_file
        self.entries: list[LogEntry] = []
        self._load()

    # ── persistence ────────────────────────────────────────────────────────
    def _load(self):
        if not os.path.exists(self.log_file):
            return
        with open(self.log_file, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    self.entries.append(LogEntry.from_dict(json.loads(line)))

    def _append_to_file(self, entry: LogEntry):
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry.to_dict()) + "\n")

    # ── public API ─────────────────────────────────────────────────────────
    def add_entry(self, event_type: str, description: str, user: str = "system") -> LogEntry:
        prev_hash = self.entries[-1].entry_hash if self.entries else self.GENESIS_HASH
        seq = len(self.entries)
        entry = LogEntry(seq, event_type, description, user, prev_hash)
        self.entries.append(entry)
        self._append_to_file(entry)
        print(f"  [+] Entry #{seq} logged | hash: {entry.entry_hash[:16]}...")
        return entry

    def verify_integrity(self) -> dict:
        """Verify the full chain. Returns a report dict."""
        result = {
            "total_entries": len(self.entries),
            "status": "INTACT",
            "tampered_at": None,
            "issues": [],
        }

        if not self.entries:
            result["status"] = "EMPTY"
            return result

        for i, entry in enumerate(self.entries):
            # 1. Recompute expected hash
            data = {
                "sequence": entry.sequence,
                "timestamp": entry.timestamp,
                "event_type": entry.event_type,
                "description": entry.description,
                "user": entry.user,
                "prev_hash": entry.prev_hash,
            }
            expected_hash = hashlib.sha256(
                json.dumps(data, sort_keys=True).encode()
            ).hexdigest()

            # 2. Hash integrity check
            if entry.entry_hash != expected_hash:
                result["status"] = "TAMPERED"
                result["tampered_at"] = i
                result["issues"].append(
                    f"Entry #{i}: hash mismatch (stored={entry.entry_hash[:16]}... "
                    f"computed={expected_hash[:16]}...)"
                )

            # 3. Chain linkage check
            expected_prev = (
                self.GENESIS_HASH if i == 0 else self.entries[i - 1].entry_hash
            )
            if entry.prev_hash != expected_prev:
                result["status"] = "TAMPERED"
                if result["tampered_at"] is None:
                    result["tampered_at"] = i
                result["issues"].append(
                    f"Entry #{i}: broken chain link "
                    f"(expected prev={expected_prev[:16]}... "
                    f"got={entry.prev_hash[:16]}...)"
                )

            # 4. Sequence order check
            if entry.sequence != i:
                result["status"] = "TAMPERED"
                if result["tampered_at"] is None:
                    result["tampered_at"] = i
                result["issues"].append(
                    f"Entry #{i}: sequence mismatch (stored seq={entry.sequence})"
                )

        return result

    def print_log(self):
        print(f"\n{'─'*70}")
        print(f"{'AUDIT LOG':^70}")
        print(f"{'─'*70}")
        for e in self.entries:
            print(f"  #{e.sequence:04d} | {e.timestamp} | {e.event_type:<20} | "
                  f"{e.user:<12} | {e.description}")
        print(f"{'─'*70}\n")

    def print_verification_report(self):
        report = self.verify_integrity()
        print(f"\n{'='*60}")
        print(f"  INTEGRITY VERIFICATION REPORT")
        print(f"{'='*60}")
        print(f"  Total entries : {report['total_entries']}")
        print(f"  Status        : {report['status']}")
        if report["tampered_at"] is not None:
            print(f"  Tampered at   : Entry #{report['tampered_at']}")
        if report["issues"]:
            print(f"\n  Issues detected:")
            for issue in report["issues"]:
                print(f"    ✗ {issue}")
        else:
            print(f"  ✓ All {report['total_entries']} entries verified. Chain intact.")
        print(f"{'='*60}\n")
        return report


# ── Demo ───────────────────────────────────────────────────────────────────
def demo():
    LOG_FILE = "demo_audit.log"
    # Clean slate for demo
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)

    print("\n╔══════════════════════════════════════════╗")
    print("║    TAMPER-EVIDENT LOGGING SYSTEM DEMO    ║")
    print("╚══════════════════════════════════════════╝\n")

    logger = TamperEvidentLogger(LOG_FILE)

    # Add legitimate entries
    print("[*] Adding log entries...")
    logger.add_entry(EventType.LOGIN_ATTEMPT.value, "User login attempt from 192.168.1.10", "alice")
    logger.add_entry(EventType.LOGIN_SUCCESS.value, "Authentication successful", "alice")
    logger.add_entry(EventType.USER_ACTIVITY.value, "Accessed /admin/dashboard", "alice")
    logger.add_entry(EventType.TRANSACTION.value, "Fund transfer: $5000 → account #8821", "alice")
    logger.add_entry(EventType.LOGIN_FAILURE.value, "Invalid password (attempt 1/3)", "bob")
    logger.add_entry(EventType.SECURITY_ALERT.value, "Multiple failed logins from 10.0.0.5", "system")

    logger.print_log()

    # Verify clean chain
    print("[*] Verifying integrity (clean state)...")
    logger.print_verification_report()

    # ── Simulate tampering ────────────────────────────────────────────────
    print("[!] Simulating tampering: modifying entry #3 in log file...\n")
    with open(LOG_FILE, "r") as f:
        lines = f.readlines()

    entry3 = json.loads(lines[3])
    entry3["description"] = "Fund transfer: $5000 → account #ATTACKER"  # tampered!
    lines[3] = json.dumps(entry3) + "\n"

    with open(LOG_FILE, "w") as f:
        f.writelines(lines)

    # Reload and verify
    logger2 = TamperEvidentLogger(LOG_FILE)
    print("[*] Verifying integrity (after tampering)...")
    logger2.print_verification_report()

    # ── Simulate deletion ─────────────────────────────────────────────────
    print("[!] Simulating deletion: removing entry #2...\n")
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)

    logger3 = TamperEvidentLogger(LOG_FILE)
    logger3.add_entry(EventType.LOGIN_ATTEMPT.value, "Login from 192.168.1.10", "charlie")
    logger3.add_entry(EventType.LOGIN_SUCCESS.value, "Auth successful", "charlie")
    logger3.add_entry(EventType.TRANSACTION.value, "Transfer $10000", "charlie")
    logger3.add_entry(EventType.SYSTEM_EVENT.value, "Session ended", "charlie")

    with open(LOG_FILE, "r") as f:
        lines = f.readlines()
    del lines[2]  # delete entry #2
    with open(LOG_FILE, "w") as f:
        f.writelines(lines)

    logger4 = TamperEvidentLogger(LOG_FILE)
    print("[*] Verifying integrity (after deletion)...")
    logger4.print_verification_report()

    # Cleanup demo file
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)


if __name__ == "__main__":
    demo()
