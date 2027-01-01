"""Integration tests: ingest, roles, dedupe, chain integrity, source tagging."""
import os
os.environ['HOST_INGEST_KEY']='host_'+'H'*48
os.environ['ZTNA_INGEST_KEY']='ztna_'+'Z'*48
os.environ['INVESTIGATOR_KEY']='investigator_'+'I'*48
os.environ['DATABASE_URL']='sqlite:///:memory:'
os.environ['FORENSIC_TENANT_ID']='pfa-demo'
os.environ.pop('AZURE_BLOB_ACCOUNT_URL', None)
os.environ.pop('AZURE_BLOB_CONTAINER', None)

from datetime import datetime, timezone
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from app import db
from app.main import app

HOST={'X-API-Key':os.environ['HOST_INGEST_KEY']}
ZTNA={'X-API-Key':os.environ['ZTNA_INGEST_KEY']}
INV={'X-API-Key':os.environ['INVESTIGATOR_KEY']}

@pytest.fixture()
def client():
    # In-memory SQLite database is reset between tests.
    db.metadata.drop_all(db.engine)
    with TestClient(app) as client:
        yield client


def sample(source='ztna-gateway', simulated=True, id=None):
    return {'event_id':id or str(uuid4()), 'source_type':source,
            'source_id':'gateway-demo' if source=='ztna-gateway' else 'linux-vm-demo',
            'event_type':'access.allowed' if source=='ztna-gateway' else 'file.created',
            'event_time':datetime.now(timezone.utc).isoformat(),
            'session_id':'session-001', 'simulated':simulated,
            'details':{'unit_test':'example'}}


def test_workflow(client):
    event=sample()
    unauthorized=client.post('/api/v1/events',json=event)
    assert unauthorized.status_code==401
    wrong=client.post('/api/v1/events',json=event,headers=HOST)
    assert wrong.status_code==401
    created=client.post('/api/v1/events',json=event,headers=ZTNA)
    assert created.status_code==201
    assert created.json()['simulated'] is True
    assert created.json()['archive_status']=='disabled'
    dup=client.post('/api/v1/events',json=event,headers=ZTNA)
    assert dup.status_code==201 and dup.json()['duplicate'] is True
    altered={**event,'event_type':'access.denied'}
    assert client.post('/api/v1/events',json=altered,headers=ZTNA).status_code==409
    timeline=client.get('/api/v1/events?session_id=session-001',headers=INV)
    assert timeline.status_code==200
    assert timeline.json()['count']==1
    assert timeline.json()['events'][0]['details']=={'unit_test':'example'}
    assert client.get('/api/v1/events',headers=HOST).status_code==401
    integrity=client.get('/api/v1/verify',headers=INV).json()
    assert integrity['valid'] is True and integrity['checked']==1


def test_linux_event_cannot_claim_mock_and_verify_tampering(client):
    assert client.post('/api/v1/events',json=sample('linux-host',True),headers=HOST).status_code==422
    ok=client.post('/api/v1/events',json=sample('linux-host',False),headers=HOST)
    assert ok.status_code==201
    assert client.get('/api/v1/verify',headers=INV).json()['valid'] is True
    with db.engine.begin() as conn:
        conn.execute(update(db.events).values(payload_json='{}'))
    result=client.get('/api/v1/verify',headers=INV).json()
    assert result['valid'] is False and result['checked']==0


def test_schema_requires_timezone(client):
    event=sample()
    event['event_time']='2026-12-02T08:00:00'
    assert client.post('/api/v1/events',json=event,headers=ZTNA).status_code==422


def test_dashboard_and_health(client):
    assert client.get('/health').json()['status']=='ok'
    assert 'AEGIS' in client.get('/').text


def test_timestamp_tamper_is_detected(client):
    from datetime import timedelta
    created=client.post('/api/v1/events',json=sample(),headers=ZTNA)
    assert created.status_code==201
    with db.engine.begin() as conn:
        conn.execute(update(db.events).values(recorded_at=datetime.now(timezone.utc)+timedelta(days=1)))
    assert client.get('/api/v1/verify',headers=INV).json()['valid'] is False


def test_denormalized_columns_tamper_is_detected(client):
    created=client.post('/api/v1/events',json=sample(),headers=ZTNA)
    assert created.status_code==201
    with db.engine.begin() as conn:
        conn.execute(update(db.events).values(source_id='modified-source'))
    assert client.get('/api/v1/verify',headers=INV).json()['valid'] is False
