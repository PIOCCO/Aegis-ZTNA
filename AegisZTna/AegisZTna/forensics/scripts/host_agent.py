"""Linux PFA collector: selected system journal entries and opt-in test directory changes.

Not a full EDR. File monitoring does NOT identify which user modified the file.
Run on your own authorized Linux VM only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import time
from datetime import datetime, timezone
from uuid import uuid4

import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / '.env')
BASE=os.getenv('API_URL','http://127.0.0.1:8000')
TOKEN=os.getenv('HOST_INGEST_KEY')
HOST=socket.gethostname()


def send(etype, details, when=None):
    if not TOKEN: raise SystemExit('Run python scripts/init_config.py first')
    payload={'event_id':str(uuid4()), 'source_type':'linux-host','source_id':HOST,
       'event_type':etype,'event_time':when or datetime.now(timezone.utc).isoformat(),
       'resource_id':HOST,'simulated':False,'details':details}
    response=requests.post(BASE+'/api/v1/events',json=payload,headers={'X-API-Key':TOKEN},timeout=10)
    response.raise_for_status()
    print('Collected',etype,details.get('path',details.get('identifier','')))


def journal_once(minutes):
    """Read only selected system journal entries; logs require appropriate group permissions."""
    try:
        proc=subprocess.run(['journalctl', '--no-pager','-o','json',f'--since=-{minutes}min','-n','100'],
                            capture_output=True,text=True,timeout=15)
    except (FileNotFoundError,subprocess.TimeoutExpired):
        print('journalctl unavailable on this machine');return
    if proc.returncode != 0:
        print('Cannot read journal:',proc.stderr.strip()[:180]);return
    count=0
    for line in proc.stdout.splitlines():
        try: record=json.loads(line)
        except ValueError: continue
        identifier=(record.get('SYSLOG_IDENTIFIER') or '').lower()
        unit=(record.get('_SYSTEMD_UNIT') or '').lower()
        if identifier not in ('sshd','sudo','systemd-logind') and unit not in ('ssh.service','sshd.service'):
            continue
        micros=record.get('__REALTIME_TIMESTAMP')
        when=(datetime.fromtimestamp(int(micros)/1e6,timezone.utc).isoformat()
              if micros else datetime.now(timezone.utc).isoformat())
        # Do not add a guessed user_id: logs are messages, not verified identities.
        details={'identifier':identifier,'unit':unit,'message':str(record.get('MESSAGE',''))[:400]}
        send('linux.journal',details,when);count+=1
    print('Selected journal events:',count)


def file_snapshot(root):
    result={}
    for f in root.rglob('*'):
        if not f.is_file() or f.is_symlink(): continue
        try:
            st=f.stat()
            if st.st_size > 10*1024*1024: continue
            # File contents are NOT transmitted, only a digest + metadata.
            with f.open('rb') as handle:
                h=hashlib.sha256()
                while block:=handle.read(65536): h.update(block)
            result[str(f.relative_to(root))]={'size':st.st_size,'sha256':h.hexdigest()}
        except (PermissionError,FileNotFoundError,OSError): continue
    return result


def watch_dir(root,seconds):
    if not root.is_dir(): raise SystemExit('Directory does not exist: '+str(root))
    before=file_snapshot(root)
    print('Watching',root,'— change files in this directory to generate real host events. Ctrl+C to stop.')
    try:
        while True:
            time.sleep(seconds)
            after=file_snapshot(root)
            for name in sorted(set(before)|set(after)):
                if name not in before: typ='file.created'
                elif name not in after: typ='file.deleted'
                elif after[name]!=before[name]: typ='file.modified'
                else: continue
                send(typ, {'path':str(root/name), 'before':before.get(name),
                           'after':after.get(name), 'attribution':'unknown'})
            before=after
    except KeyboardInterrupt:
        print('Stopped')


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--journal-once',action='store_true',help='collect recent journal entries on Linux')
    parser.add_argument('--minutes',type=int,default=10)
    parser.add_argument('--watch-dir',type=Path,help='watch a designated test directory')
    parser.add_argument('--poll',type=float,default=2.0)
    args=parser.parse_args()
    if not args.journal_once and not args.watch_dir:
        parser.error('Choose --journal-once and/or --watch-dir')
    if args.journal_once: journal_once(args.minutes)
    if args.watch_dir: watch_dir(args.watch_dir.resolve(),args.poll)
