"""Explicitly simulated gateway access and session events. Replace with real gateway feed later."""
import os
from pathlib import Path
from datetime import datetime, timezone, timedelta
from uuid import uuid4
import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / '.env')
base = os.getenv('API_URL','http://127.0.0.1:8000')
token = os.getenv('ZTNA_INGEST_KEY')
if not token: raise SystemExit('Run scripts/init_config.py first')
now = datetime.now(timezone.utc)
session = 'demo-'+uuid4().hex[:12]
for i, event_type in enumerate(['auth.success', 'access.allowed', 'session.started', 'session.ended']):
    payload = {'event_id':str(uuid4()), 'event_time':(now+timedelta(seconds=i)).isoformat(),
      'source_type':'ztna-gateway','source_id':'SIMULATED-GATEWAY', 'event_type':event_type,
      'user_id':'demo-alice', 'session_id':session,'resource_id':'linux-vm-demo',
      'simulated':True, 'details':{'origin':'mock_ztna.py','note':'PFA simulated example, not real gateway data'}}
    r = requests.post(base+'/api/v1/events',json=payload,headers={'X-API-Key':token},timeout=12)
    r.raise_for_status()
    print(event_type, r.json()['chain_hash'][:18])
print('Session:',session)
