import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from threading import Lock
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse
from sqlalchemy import select, insert, update, text, func
from app import db, archive
from app.config import TENANT_ID, HOST_KEY, ZTNA_KEY, INVESTIGATOR_KEY, check_keys
from app.schemas import ForensicEvent

logger = logging.getLogger('aegis.forensics')

# SQLite single-process demo lock. PostgreSQL uses an advisory transaction lock.
local_lock = Lock()
GENESIS = '0' * 64


def digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def to_utc_iso(when):
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)  # SQLite stores naive UTC
    return when.astimezone(timezone.utc).isoformat()


def chain_hash(previous, payload_hash, tenant_id, event_id, recorded_at):
    return digest('|'.join([previous, payload_hash, tenant_id, event_id, to_utc_iso(recorded_at)]))


def require_auth(key, allowed):
    if not key or not any(hmac.compare_digest(key, candidate) for candidate in allowed):
        raise HTTPException(401, 'Invalid API key')


def safe_summary(row):
    event = dict(row)
    event.pop('payload_json', None)
    for t in ('event_time', 'recorded_at'):
        event[t] = event[t].isoformat()
    event['simulated'] = bool(event['simulated'])
    return event


@asynccontextmanager
async def lifespan(app):
    check_keys()
    db.create_tables()
    yield

app = FastAPI(title='AEGIS Forensic Evidence MVP', version='0.1.0', lifespan=lifespan,
              description='Student prototype: evidence events + SHA-256 verification + timeline')

@app.get('/health')
def health():
    return {
        'status': 'ok',
        'system': 'aegis-forensics',
        'archive_enabled': archive.is_enabled(),
        'database_dialect': db.engine.dialect.name,
    }

@app.post('/api/v1/events', status_code=201)
def collect(event: ForensicEvent, x_api_key: str | None = Header(None)):
    allowed = [HOST_KEY] if event.source_type == 'linux-host' else [ZTNA_KEY]
    require_auth(x_api_key, allowed)
    # A real event can't be claimed by a mock caller with an unrelated key.
    if event.source_type == 'linux-host' and event.simulated:
        raise HTTPException(422, 'Host collector cannot submit simulated events')

    payload = event.model_dump(mode='json')
    payload['tenant_id'] = TENANT_ID  # Server binds tenant, never trust client-provided tenant.
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    payload_hash = digest(canonical)
    event_id = str(event.event_id)
    recorded_at = datetime.now(timezone.utc)
    with local_lock:
        with db.engine.begin() as conn:
            if db.engine.dialect.name == 'postgresql':
                # Serialize global append across workers for the chain.
                conn.execute(text('SELECT pg_advisory_xact_lock(783419)'))
            existing = conn.execute(select(db.events).where(db.events.c.event_id == event_id)).mappings().first()
            if existing:
                if existing['payload_sha256'] != payload_hash:
                    raise HTTPException(409, 'Event ID already exists with different content')
                result = safe_summary(existing)
                result['duplicate'] = True
                return result
            last = conn.execute(select(db.events.c.chain_hash).order_by(db.events.c.id.desc()).limit(1)).scalar_one_or_none()
            prev_hash = last or GENESIS
            record = {
                'event_id': event_id, 'tenant_id': TENANT_ID,
                'source_type': event.source_type, 'source_id': event.source_id,
                'event_type': event.event_type, 'event_time': event.event_time,
                'recorded_at': recorded_at, 'user_id': event.user_id,
                'session_id': event.session_id, 'resource_id': event.resource_id,
                'simulated': int(event.simulated), 'payload_json': canonical,
                'payload_sha256': payload_hash, 'prev_hash': prev_hash,
                'chain_hash': chain_hash(prev_hash, payload_hash, TENANT_ID, event_id, recorded_at),
                'archive_status': 'pending' if archive.is_enabled() else 'disabled',
            }
            conn.execute(insert(db.events).values(**record))
    # Archive failure must not erase a successfully stored primary event.
    if archive.is_enabled():
        try:
            archive.upload_evidence(record)
            status = 'archived'
        except Exception:
            logger.exception('Azure Blob archive upload failed for event_id=%s', event_id)
            status = 'failed'
        with db.engine.begin() as conn:
            conn.execute(update(db.events).where(db.events.c.event_id == event_id).values(archive_status=status))
        record['archive_status'] = status
    return {**safe_summary(record), 'duplicate': False}


@app.get('/api/v1/events')
def list_events(x_api_key: str | None = Header(None), limit: int = Query(100, ge=1, le=500),
                session_id: str | None = None, source_type: str | None = None):
    require_auth(x_api_key, [INVESTIGATOR_KEY])
    statement = select(db.events).where(db.events.c.tenant_id == TENANT_ID)
    if session_id:
        statement = statement.where(db.events.c.session_id == session_id)
    if source_type:
        statement = statement.where(db.events.c.source_type == source_type)
    statement = statement.order_by(db.events.c.event_time.desc(), db.events.c.id.desc()).limit(limit)
    with db.engine.connect() as conn:
        rows = conn.execute(statement).mappings().all()
    result = []
    for row in rows:
        entry = safe_summary(row)
        entry['details'] = json.loads(row['payload_json']).get('details', {})
        result.append(entry)
    return {'count': len(result), 'events': result}


@app.get('/api/v1/verify')
def verify_chain(x_api_key: str | None = Header(None)):
    require_auth(x_api_key, [INVESTIGATOR_KEY])
    previous = GENESIS
    checked = 0
    with db.engine.connect() as conn:
        for row in conn.execute(select(db.events).order_by(db.events.c.id)).mappings():
            computed_payload = digest(row['payload_json'])
            expected = chain_hash(previous, computed_payload, row['tenant_id'], row['event_id'], row['recorded_at'])
            try:
                body = json.loads(row['payload_json'])
                event_dt = datetime.fromisoformat(body['event_time'].replace('Z', '+00:00'))
                columns_match = (str(body['event_id']) == row['event_id'] and
                    body['tenant_id'] == row['tenant_id'] and
                    to_utc_iso(event_dt) == to_utc_iso(row['event_time']) and
                    all(body.get(k) == row[k] for k in
                        ('source_type', 'source_id', 'event_type', 'user_id', 'session_id', 'resource_id')) and
                    bool(body['simulated']) == bool(row['simulated']))
            except (ValueError, KeyError, TypeError):
                columns_match = False
            if (row['tenant_id'] != TENANT_ID or not columns_match or
                computed_payload != row['payload_sha256'] or row['prev_hash'] != previous or
                row['chain_hash'] != expected):
                return {'valid': False, 'checked': checked, 'failed_at_event_id': row['event_id']}
            previous = row['chain_hash']
            checked += 1
    return {'valid': True, 'checked': checked, 'head_hash': previous,
            'note': 'Detects in-place edits; not a trusted independent chain anchor.'}


@app.get('/', response_class=HTMLResponse)
def dashboard():
    from pathlib import Path
    return (Path(__file__).resolve().parent / 'dashboard.html').read_text(encoding='utf-8')
