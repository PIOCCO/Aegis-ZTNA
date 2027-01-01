"""Zero-touch sidecar log bridge for AegisZTNA Gateway -> AEGIS Forensic API.

Reads logs passively from the unmodified `aegisztna-gateway` binary (via systemd
journalctl or a log file) without modifying ZTNA source code or binaries.

Parses the structured `[AUDIT]`, `[PANIC]`, and lifecycle `[INFO]` lines emitted by
`internal/gateway/middleware.go` and `cmd/gateway/main.go`, converts them into
AEGIS forensic events (`source_type="ztna-gateway"`, `simulated=False`), and
forwards them to `POST /api/v1/events` with deterministic UUIDv5 deduplication.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / '.env')

# Matches middleware.go RequestLogger output:
# [AUDIT] id=req-abc method=POST path=/v1/session client_ip=1.2.3.4:54321 mtls_subject="user-101" status=200 duration=1.2ms
AUDIT_RE = re.compile(
    r'\[AUDIT\]\s+'
    r'id=(?P<req_id>\S+)\s+'
    r'method=(?P<method>\S+)\s+'
    r'path=(?P<path>\S+)\s+'
    r'client_ip=(?P<client_ip>\S+)\s+'
    r'mtls_subject="(?P<mtls_subject>[^"]*)"\s+'
    r'status=(?P<status>\d+)\s+'
    r'duration=(?P<duration>\S+)'
)

# Matches middleware.go RecoveryMiddleware output:
# [PANIC] id=req-abc recovered from error: ... on path /v1/session
PANIC_RE = re.compile(
    r'\[PANIC\]\s+id=(?P<req_id>\S+)\s+recovered from error:\s+(?P<error>.+?)\s+on path\s+(?P<path>\S+)'
)

# Matches Go stdlib log timestamp prefix: 2026/12/16 11:08:05 ...
GO_TS_RE = re.compile(r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+')


def classify_audit_event(path: str, status: int) -> str:
    """Map an HTTP audit line from aegisztna-gateway to a semantic forensic event_type."""
    if path == '/v1/session':
        if 200 <= status < 300:
            return 'session.started'
        if status == 401:
            return 'auth.failure'
        if status == 403:
            return 'access.denied'
        if status == 429:
            return 'policy.rate_limited'
        if status == 503:
            return 'gateway.draining_rejected'
        return 'session.error'
    if path.startswith('/v1/audit'):
        if 200 <= status < 300:
            return 'audit.queried'
        if status in (401, 403):
            return 'access.denied'
        return 'audit.error'
    if status == 401:
        return 'auth.failure'
    if status == 403:
        return 'access.denied'
    if status == 429:
        return 'policy.rate_limited'
    return 'gateway.request'


def _extract_timestamp(line: str, fallback_iso: str | None = None) -> str:
    if fallback_iso:
        return fallback_iso
    m = GO_TS_RE.match(line)
    if m:
        dt = datetime.strptime(m.group('ts'), '%Y/%m/%d %H:%M:%S').replace(tzinfo=timezone.utc)
        return dt.isoformat()
    return datetime.now(timezone.utc).isoformat()


def _deterministic_event_id(source_id: str, event_time: str, fingerprint: str) -> str:
    return str(uuid5(NAMESPACE_URL, f'aegis-ztna:{source_id}:{event_time}:{fingerprint}'))


def parse_gateway_line(
    line: str,
    source_id: str,
    event_time_iso: str | None = None,
    include_health: bool = False,
) -> dict | None:
    """Parse one log line from aegisztna-gateway into a ForensicEvent payload, or None."""
    line = line.strip()
    if not line:
        return None

    when = _extract_timestamp(line, event_time_iso)

    m = AUDIT_RE.search(line)
    if m:
        path = m.group('path')
        if path == '/v1/health' and not include_health:
            return None
        status = int(m.group('status'))
        mtls_subject = m.group('mtls_subject')
        req_id = m.group('req_id')
        event_type = classify_audit_event(path, status)
        user_id = mtls_subject if mtls_subject and mtls_subject != 'none' else None
        return {
            'event_id': _deterministic_event_id(source_id, when, f'audit:{req_id}:{path}:{status}'),
            'source_type': 'ztna-gateway',
            'source_id': source_id,
            'event_type': event_type,
            'event_time': when,
            'user_id': user_id,
            'session_id': req_id,
            'resource_id': path,
            'simulated': False,
            'details': {
                'correlation_id': req_id,
                'method': m.group('method'),
                'path': path,
                'client_ip': m.group('client_ip'),
                'mtls_subject': mtls_subject,
                'http_status': status,
                'duration': m.group('duration'),
                'collector': 'ztna_log_bridge',
            },
        }

    m_panic = PANIC_RE.search(line)
    if m_panic:
        req_id = m_panic.group('req_id')
        path = m_panic.group('path')
        return {
            'event_id': _deterministic_event_id(source_id, when, f'panic:{req_id}:{path}'),
            'source_type': 'ztna-gateway',
            'source_id': source_id,
            'event_type': 'gateway.panic',
            'event_time': when,
            'session_id': req_id,
            'resource_id': path,
            'simulated': False,
            'details': {
                'correlation_id': req_id,
                'path': path,
                'error': m_panic.group('error')[:300],
                'collector': 'ztna_log_bridge',
            },
        }

    if '[INFO]' in line:
        lifecycle_type = None
        if 'mTLS Control Plane listening' in line:
            lifecycle_type = 'gateway.started'
        elif 'Transitioning gateway to DRAINING' in line:
            lifecycle_type = 'gateway.draining'
        elif 'Gateway terminated cleanly' in line:
            lifecycle_type = 'gateway.terminated'
        if lifecycle_type:
            return {
                'event_id': _deterministic_event_id(source_id, when, f'lifecycle:{lifecycle_type}'),
                'source_type': 'ztna-gateway',
                'source_id': source_id,
                'event_type': lifecycle_type,
                'event_time': when,
                'resource_id': source_id,
                'simulated': False,
                'details': {
                    'message': line[-300:],
                    'collector': 'ztna_log_bridge',
                },
            }

    return None


def send_event(payload: dict, api_url: str, api_key: str, retries: int = 3) -> dict:
    """POST one parsed event to the Forensic API with simple exponential backoff."""
    url = api_url.rstrip('/') + '/api/v1/events'
    headers = {'X-API-Key': api_key, 'Content-Type': 'application/json'}
    last_exc = None
    for attempt in range(1, retries + 1):
        try:
            resp = requests.post(url, json=payload, headers=headers, timeout=10)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(min(2 ** attempt, 8))
    raise last_exc


def _journal_timestamp(record: dict) -> str:
    micros = record.get('__REALTIME_TIMESTAMP')
    if micros:
        return datetime.fromtimestamp(int(micros) / 1e6, timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def run_journal(unit: str, follow: bool, minutes: int, source_id: str,
                api_url: str, api_key: str, include_health: bool, dry_run: bool) -> int:
    cmd = ['journalctl', '-u', unit, '--no-pager', '-o', 'json']
    if follow:
        cmd.extend(['-f', f'--since=-{minutes}min'])
    else:
        cmd.extend([f'--since=-{minutes}min', '-n', '500'])

    sent = 0
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except FileNotFoundError:
        raise SystemExit('journalctl is unavailable on this host (use --file on Windows/macOS).')

    assert proc.stdout is not None
    try:
        for raw in proc.stdout:
            try:
                record = json.loads(raw)
            except ValueError:
                continue
            message = str(record.get('MESSAGE', ''))
            when = _journal_timestamp(record)
            payload = parse_gateway_line(message, source_id, event_time_iso=when, include_health=include_health)
            if not payload:
                continue
            if dry_run:
                print(json.dumps(payload, ensure_ascii=False))
                sent += 1
                continue
            try:
                res = send_event(payload, api_url, api_key)
                sent += 1
                dup = ' (dup)' if res.get('duplicate') else ''
                print(f"Forwarded {payload['event_type']} [{payload['event_id'][:8]}]{dup}", flush=True)
            except Exception as exc:
                print(f"WARN failed to forward {payload['event_id']}: {exc}", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        proc.terminate()
    finally:
        proc.wait(timeout=5)
    return sent


def run_file(path: Path, follow: bool, source_id: str,
             api_url: str, api_key: str, include_health: bool, dry_run: bool) -> int:
    if not path.is_file():
        raise SystemExit(f'Log file not found: {path}')
    sent = 0
    with path.open('r', encoding='utf-8', errors='replace') as handle:
        try:
            while True:
                line = handle.readline()
                if not line:
                    if not follow:
                        break
                    time.sleep(0.5)
                    continue
                payload = parse_gateway_line(line, source_id, include_health=include_health)
                if not payload:
                    continue
                if dry_run:
                    print(json.dumps(payload, ensure_ascii=False))
                    sent += 1
                    continue
                res = send_event(payload, api_url, api_key)
                sent += 1
                dup = ' (dup)' if res.get('duplicate') else ''
                print(f"Forwarded {payload['event_type']} [{payload['event_id'][:8]}]{dup}", flush=True)
        except KeyboardInterrupt:
            pass
    return sent


def main():
    parser = argparse.ArgumentParser(
        description='Passive read-only ZTNA Gateway log bridge -> AEGIS Forensic API'
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--journal-follow', action='store_true', help='Follow systemd journal for aegisztna-gateway')
    mode.add_argument('--journal-once', action='store_true', help='Read recent systemd journal entries once')
    mode.add_argument('--file', type=Path, help='Read gateway log lines from a plain text file')

    parser.add_argument('--follow', action='store_true', help='With --file, keep tailing for new lines')
    parser.add_argument('--unit', default='aegisztna-gateway.service', help='Systemd unit name of ZTNA gateway')
    parser.add_argument('--minutes', type=int, default=10, help='Lookback window in minutes for journalctl')
    parser.add_argument('--source-id', default=os.getenv('ZTNA_SOURCE_ID', socket.gethostname()),
                        help='Gateway identifier recorded as source_id')
    parser.add_argument('--include-health', action='store_true', help='Also forward /v1/health probe requests')
    parser.add_argument('--dry-run', action='store_true', help='Print parsed events as JSON without sending')
    args = parser.parse_args()

    api_url = os.getenv('API_URL', 'http://127.0.0.1:8000')
    api_key = os.getenv('ZTNA_INGEST_KEY', '')
    if not args.dry_run and not api_key:
        raise SystemExit('ZTNA_INGEST_KEY is required (set in .env or environment).')

    if args.file:
        count = run_file(args.file, args.follow, args.source_id, api_url, api_key, args.include_health, args.dry_run)
    else:
        count = run_journal(args.unit, args.journal_follow, args.minutes, args.source_id,
                            api_url, api_key, args.include_health, args.dry_run)
    print(f'Bridge processed {count} ZTNA event(s).')


if __name__ == '__main__':
    main()
