"""Retry Azure uploads when enabled. Safe to run periodically as a one-off job."""
from sqlalchemy import select, update
from app import db, archive
from app.config import check_keys

if __name__=='__main__':
    check_keys()
    if not archive.is_enabled(): raise SystemExit('Azure Blob archive is not configured.')
    db.create_tables()
    with db.engine.connect() as conn:
        pending=[dict(r) for r in conn.execute(select(db.events).where(
            db.events.c.archive_status.in_(['pending','failed'])).order_by(db.events.c.id).limit(100)).mappings()]
    ok=0
    for row in pending:
        try:
            archive.upload_evidence(row)
            with db.engine.begin() as conn:
                conn.execute(update(db.events).where(db.events.c.id==row['id']).values(archive_status='archived'))
            ok+=1
        except Exception as exc:
            print('Failed',row['event_id'],str(exc)[:150])
    print('Archived',ok,'of',len(pending))
