"""Tests for the zero-touch ZTNA Gateway log bridge and Azure Managed Identity config."""
import os
os.environ['HOST_INGEST_KEY'] = 'host_' + 'H' * 48
os.environ['ZTNA_INGEST_KEY'] = 'ztna_' + 'Z' * 48
os.environ['INVESTIGATOR_KEY'] = 'investigator_' + 'I' * 48
os.environ['DATABASE_URL'] = 'sqlite:///:memory:'
os.environ['FORENSIC_TENANT_ID'] = 'tenant-corp'
os.environ.pop('AZURE_BLOB_ACCOUNT_URL', None)
os.environ.pop('AZURE_BLOB_CONTAINER', None)

import pytest
from fastapi.testclient import TestClient

from app import db
from app.main import app
from scripts.ztna_log_bridge import parse_gateway_line

ZTNA = {'X-API-Key': os.environ['ZTNA_INGEST_KEY']}
INV = {'X-API-Key': os.environ['INVESTIGATOR_KEY']}


@pytest.fixture()
def client():
    db.metadata.drop_all(db.engine)
    with TestClient(app) as c:
        yield c


def test_parse_real_ztna_audit_lines():
    ok_line = (
        '2026/12/16 11:05:10 [AUDIT] id=req-0123456789abcdef method=POST path=/v1/session '
        'client_ip=10.10.1.5:51234 mtls_subject="user-101" status=200 duration=1.42ms'
    )
    ev = parse_gateway_line(ok_line, source_id='aegisztna-dev-gateway-node-01')
    assert ev is not None
    assert ev['source_type'] == 'ztna-gateway'
    assert ev['source_id'] == 'aegisztna-dev-gateway-node-01'
    assert ev['event_type'] == 'session.started'
    assert ev['user_id'] == 'user-101'
    assert ev['session_id'] == 'req-0123456789abcdef'
    assert ev['simulated'] is False
    assert ev['details']['http_status'] == 200
    assert ev['details']['client_ip'] == '10.10.1.5:51234'

    # Deterministic UUIDv5 ensures log replay never creates duplicate evidence
    ev_replay = parse_gateway_line(ok_line, source_id='aegisztna-dev-gateway-node-01')
    assert ev_replay['event_id'] == ev['event_id']

    denied_line = (
        '2026/12/16 11:05:12 [AUDIT] id=req-fedcba987654 method=POST path=/v1/session '
        'client_ip=198.51.100.7:44321 mtls_subject="user-999" status=403 duration=0.8ms'
    )
    ev_denied = parse_gateway_line(denied_line, source_id='gw-01')
    assert ev_denied['event_type'] == 'access.denied'
    assert ev_denied['user_id'] == 'user-999'

    unauth_line = (
        '2026/12/16 11:05:13 [AUDIT] id=req-aaa111 method=GET path=/v1/session '
        'client_ip=198.51.100.9:12345 mtls_subject="none" status=401 duration=0.3ms'
    )
    ev_unauth = parse_gateway_line(unauth_line, source_id='gw-01')
    assert ev_unauth['event_type'] == 'auth.failure'
    assert ev_unauth['user_id'] is None


def test_health_probes_skipped_by_default():
    health_line = (
        '2026/12/16 11:05:15 [AUDIT] id=req-hlth1 method=GET path=/v1/health '
        'client_ip=168.63.129.16:40000 mtls_subject="none" status=200 duration=0.1ms'
    )
    assert parse_gateway_line(health_line, source_id='gw-01') is None
    ev = parse_gateway_line(health_line, source_id='gw-01', include_health=True)
    assert ev is not None
    assert ev['event_type'] == 'gateway.request'


def test_parse_panic_and_lifecycle_lines():
    panic_line = '2026/12/16 11:06:00 [PANIC] id=req-crash1 recovered from error: nil deref on path /v1/session'
    ev_panic = parse_gateway_line(panic_line, source_id='gw-01')
    assert ev_panic['event_type'] == 'gateway.panic'
    assert ev_panic['details']['path'] == '/v1/session'

    drain_line = '2026/12/16 11:07:00 [INFO] Received signal terminated. Transitioning gateway to DRAINING...'
    ev_drain = parse_gateway_line(drain_line, source_id='gw-01')
    assert ev_drain['event_type'] == 'gateway.draining'


def test_end_to_end_bridge_ingestion_and_chain_verification(client):
    lines = [
        '2026/12/16 11:10:00 [INFO] AegisZTNA Gateway (gw-01) mTLS Control Plane listening on HTTPS :8443 (TLS 1.3 mTLS)',
        '2026/12/16 11:10:05 [AUDIT] id=req-0001 method=POST path=/v1/session client_ip=10.10.1.9:50000 mtls_subject="alice" status=200 duration=2.1ms',
        '2026/12/16 11:10:08 [AUDIT] id=req-0002 method=POST path=/v1/session client_ip=203.0.113.5:50001 mtls_subject="mallory" status=403 duration=0.9ms',
    ]
    payloads = [parse_gateway_line(line, source_id='gw-01') for line in lines]
    assert all(p is not None for p in payloads)

    for p in payloads:
        resp = client.post('/api/v1/events', json=p, headers=ZTNA)
        assert resp.status_code == 201
        assert resp.json()['simulated'] is False
        assert resp.json()['duplicate'] is False

    # Replay the second event -> idempotent duplicate=True
    replay = client.post('/api/v1/events', json=payloads[1], headers=ZTNA)
    assert replay.status_code == 201
    assert replay.json()['duplicate'] is True

    # Verify full forensic hash chain
    verify = client.get('/api/v1/verify', headers=INV).json()
    assert verify['valid'] is True
    assert verify['checked'] == 3
