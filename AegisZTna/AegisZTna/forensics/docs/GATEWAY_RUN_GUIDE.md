# Running the Digital Forensics Service with AegisZTNA Gateway

The Digital Forensics FastAPI service (`forensics/`) is integrated into **AegisZTNA** in a **non-breaking, opt-in** way so existing lab workflows (`go test ./...` and `go run ./cmd/gateway ...`) continue to work unchanged even when the forensics server is stopped.

There are **two ways** to connect the Go gateway to the Forensics service:

---

## Option 1: Native Gateway Forwarder (Recommended for Local Lab & Dev)

[`cmd/gateway/main.go`](../../cmd/gateway/main.go) includes two optional flags:
- `-forensics-api-url` (e.g. `http://127.0.0.1:8000`)
- `-forensics-api-key` (or env var `AEGIS_FORENSICS_API_KEY`)

When `-forensics-api-url` is set, [`internal/forensic/external_forwarder.go`](../../internal/forensic/external_forwarder.go) asynchronously ships committed forensic events to `POST /api/v1/events` using a bounded queue (256 events) and a 3s HTTP timeout—if the forensics server is down, events are dropped with a warning and **never block or crash the gateway**.

### Step 1: Start the Forensics Service (Terminal 1)

```powershell
cd AegisZTna\AegisZTna\forensics
python -m venv .venv
.venv\Scripts\Activate.ps1        # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python scripts/init_config.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `.env` in `forensics/` and copy:
- `ZTNA_INGEST_KEY` (used by the gateway)
- `INVESTIGATOR_KEY` (used to log into the web dashboard at `http://127.0.0.1:8000`)

### Step 2: Start the Go Gateway with Forensics Enabled (Terminal 2)

```powershell
cd AegisZTna\AegisZTna
go run ./cmd/gateway -listen :8443 -tunnel :8444 -auto-certs -forensics-api-url http://127.0.0.1:8000 -forensics-api-key "<ZTNA_INGEST_KEY>"
```

*(If you omit `-forensics-api-url`, the gateway runs normally in standalone lab mode.)*

### Step 3: View the Timeline
1. Open `http://127.0.0.1:8000` in your browser.
2. Enter `INVESTIGATOR_KEY` from `forensics/.env`.
3. Click **Charger la chronologie** and **Vérifier l'intégrité**.

---

## Option 2: Zero-Touch Sidecar Log Bridge (Production / Systemd Linux)

If you want to capture `[AUDIT]`, `[PANIC]`, and lifecycle `[INFO]` logs from `aegisztna-gateway` without passing any extra flags, run the passive log bridge:

```bash
# On Linux with systemd:
sudo API_URL="http://127.0.0.1:8000" ZTNA_INGEST_KEY="<ZTNA_INGEST_KEY>" bash forensics/scripts/install_gateway_bridge.sh
```

Or run it directly against a gateway log file:

```bash
python forensics/scripts/ztna_log_bridge.py --log-file /var/log/aegisztna-gateway.log
```

---

## Verification

Run both test suites independently:

```powershell
# 1. Go ZTNA suite (from AegisZTna\AegisZTna)
go test ./...

# 2. Python Forensics suite (from AegisZTna\AegisZTna\forensics)
python -m pytest -q
```
