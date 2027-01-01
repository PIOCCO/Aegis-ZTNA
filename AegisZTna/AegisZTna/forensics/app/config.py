import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / '.env')

TENANT_ID = os.getenv('FORENSIC_TENANT_ID', 'pfa-demo')
DATABASE_URL = os.getenv('DATABASE_URL', 'sqlite:///./aegis_forensics.db')
HOST_KEY = os.getenv('HOST_INGEST_KEY', '')
ZTNA_KEY = os.getenv('ZTNA_INGEST_KEY', '')
INVESTIGATOR_KEY = os.getenv('INVESTIGATOR_KEY', '')
BLOB_ACCOUNT_URL = os.getenv('AZURE_BLOB_ACCOUNT_URL', '')
BLOB_CONTAINER = os.getenv('AZURE_BLOB_CONTAINER', '')
AZURE_CLIENT_ID = os.getenv('AZURE_CLIENT_ID', '')


def check_keys():
    keys = [HOST_KEY, ZTNA_KEY, INVESTIGATOR_KEY]
    if any(len(k) < 32 or k.startswith('REPLACE_') for k in keys):
        raise RuntimeError('Missing/weak API keys. Run: python scripts/init_config.py')
    if len(set(keys)) != 3:
        raise RuntimeError('All three API keys must be different')
