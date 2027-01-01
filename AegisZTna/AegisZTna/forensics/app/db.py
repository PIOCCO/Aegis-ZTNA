from sqlalchemy import create_engine, MetaData, Table, Column, Integer, String, Text, DateTime, select, func, Index
from sqlalchemy.pool import StaticPool
from app.config import DATABASE_URL

metadata = MetaData()
events = Table(
    'forensic_events', metadata,
    Column('id', Integer, primary_key=True),
    Column('event_id', String(64), nullable=False, unique=True),
    Column('tenant_id', String(100), nullable=False),
    Column('source_type', String(40), nullable=False),
    Column('source_id', String(120), nullable=False),
    Column('event_type', String(120), nullable=False),
    Column('event_time', DateTime(timezone=True), nullable=False),
    Column('recorded_at', DateTime(timezone=True), nullable=False),
    Column('user_id', String(120)),
    Column('session_id', String(120)),
    Column('resource_id', String(120)),
    Column('simulated', Integer, nullable=False),
    Column('payload_json', Text, nullable=False),
    Column('payload_sha256', String(64), nullable=False),
    Column('prev_hash', String(64), nullable=False),
    Column('chain_hash', String(64), nullable=False),
    Column('archive_status', String(20), nullable=False, default='disabled'),
)
Index('ix_events_tenant_time', events.c.tenant_id, events.c.event_time)


def build_engine(url=DATABASE_URL):
    opts = {'future': True, 'pool_pre_ping': True}
    if url.startswith('sqlite'):
        opts['connect_args'] = {'check_same_thread': False, 'timeout': 30}
        if ':memory:' in url:
            opts['poolclass'] = StaticPool
    return create_engine(url, **opts)

engine = build_engine()


def create_tables():
    metadata.create_all(engine)
