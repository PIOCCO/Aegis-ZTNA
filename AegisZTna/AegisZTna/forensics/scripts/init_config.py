"""Create local secrets without printing them or overwriting an existing .env."""
import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / '.env'
if path.exists():
    raise SystemExit('.env already exists — no changes made')
config = f'''FORENSIC_TENANT_ID=pfa-demo
DATABASE_URL=sqlite:///./aegis_forensics.db
HOST_INGEST_KEY={secrets.token_urlsafe(36)}
ZTNA_INGEST_KEY={secrets.token_urlsafe(36)}
INVESTIGATOR_KEY={secrets.token_urlsafe(36)}
API_URL=http://127.0.0.1:8000
# Optional Azure integration (read docs/AZURE.md)
# AZURE_BLOB_ACCOUNT_URL=https://YOURACCOUNT.blob.core.windows.net
# AZURE_BLOB_CONTAINER=aegis-evidence
'''
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd,'w') as f:
    f.write(config)
print('Configuration créée dans .env (clés privées générées).')
