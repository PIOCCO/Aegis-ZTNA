# Guide d'Intégration Forensic sur Microsoft Azure (PFA AegisZTNA)

Ce module (`forensics/`) intègre la partie **Digital Forensics (Phase 4)** au projet **AegisZTNA** sur Microsoft Azure **sans modifier aucune ligne de code Go, aucun binaire ZTNA (`gateway.exe` / `aegisztna-gateway`), ni aucun module Terraform existant de ton binôme**.

---

## 1. Architecture Intégrée sur Azure

```mermaid
flowchart LR
    subgraph Existing["Infrastructure ZTNA existante (INTACTE — ton binôme)"]
        GW["VM Gateway ZTNA\n(private_gateway_subnet 10.10.2.0/24)\naegisztna-gateway.service"]
        BRIDGE["Sidecar Lecture Seule\naegis-ztna-log-bridge.service\n(lit journalctl sans toucher le binaire)"]
        WORM["Azure Storage WORM\naegisdevauditdev01\nContainer: aegisztna-dev-audit-snapshots\n(Immutabilité 90j, Zero Shared Keys)"]
        MI["Managed Identity\naegisztna-dev-auditor-mi\n(Storage Blob Data Contributor)"]
    end

    subgraph NewForensics["Module Forensic AJOUTÉ (forensics/)"]
        FVM["VM Forensic\naegisztna-dev-forensic-node-01\n(private_data_subnet 10.10.3.0/24)"]
        API["FastAPI + Dashboard\n(Uvicorn :8000 / Nginx HTTPS :443)"]
        PG["PostgreSQL\n(Chaîne SHA-256 + pg_advisory_xact_lock)"]
    end

    GW -. "logs [AUDIT] -> journald" .-> BRIDGE
    BRIDGE -- "POST /api/v1/events\n(Réseau privé VNet :8000)" --> API
    API --> PG
    API -- "Archivage JSON via VNet Service Endpoint" --> WORM
    MI -. "Identité attachée à la VM Forensic" .-> FVM
```

### Pourquoi cette architecture respecte 100 % les contraintes ZTNA et Azure ?
1. **Zéro modification ZTNA** : aucun fichier dans `cmd/`, `internal/`, `infrastructure/terraform/` ni aucun binaire n'est touché.
2. **Réutilisation directe du stockage WORM de ton binôme** : dans `infrastructure/terraform/modules/object-storage/main.tf`, le Storage Account `aegisdevauditdev01` bloque Internet (`default_action = "Deny"`) et n'autorise que `private_gateway_subnet` et `private_data_subnet`, avec `shared_access_key_enabled = false`. En plaçant la VM Forensic dans `private_data_subnet` (`10.10.3.0/24`) avec la Managed Identity `aegisztna-dev-auditor-mi` déjà créée par ton binôme, l'archivage Azure Blob fonctionne **sans aucune clé de stockage** et en respectant strictement le pare-feu Zero Trust.
3. **Collecte réelle sans toucher le binaire ZTNA** : le binaire `aegisztna-gateway` émet déjà des lignes `[AUDIT]` structurées dans `journald`. Le script `scripts/ztna_log_bridge.py` les lit passivement en lecture seule et les envoie à l'API Forensic (`simulated = false`).

---

## 2. Prérequis sur ton PC (pour déployer sur Azure)

Sur Windows, installe **Azure CLI** et **Terraform** (si pas encore installés) :
```powershell
winget install Microsoft.AzureCLI
winget install Hashicorp.Terraform
```
Puis redémarre ton terminal PowerShell et connecte-toi à Azure :
```powershell
az login
az account show
```

---

## 3. Étape par étape : Déploiement sur Azure

### Étape 1 — Vérifier que l'infrastructure ZTNA de ton binôme existe sur Azure
Assure-toi que le Resource Group `aegisztna-dev-rg` existe dans l'abonnement Azure :
```powershell
az resource list --resource-group aegisztna-dev-rg -o table
```
Tu dois y voir : `aegisztna-dev-vnet`, `aegisdevauditdev01`, `aegisztna-dev-auditor-mi`, `aegisztna-dev-gateway-node-01`.

### Étape 2 — Provisionner la VM Forensic avec Terraform (état séparé)
```powershell
cd C:\pfa\AegisZTna\AegisZTna\forensics\infrastructure\terraform
Copy-Item terraform.tfvars.example terraform.tfvars
```
Édite `terraform.tfvars` avec :
- `subscription_id` : l'ID de ton abonnement Azure (`az account show --query id -o tsv`)
- `ssh_public_key` : le contenu de ta clé publique SSH (`Get-Content $HOME\.ssh\id_ed25519.pub` ou génère-en une avec `ssh-keygen -t ed25519`)
- `allowed_investigator_cidr` : ton IP publique suivie de `/32` (pour sécuriser SSH et HTTPS)

Lance Terraform :
```powershell
terraform init
terraform validate
terraform plan -out=tfplan
terraform apply tfplan
```
Note les sorties (`terraform output`) :
- `forensic_public_ip` (ex. `20.x.x.x`) → accès Dashboard HTTPS & déploiement SSH
- `forensic_private_ip` (ex. `10.10.3.4`) → URL interne pour la Gateway ZTNA

### Étape 3 — Déployer l'application Python Forensic sur la VM Azure
Depuis PowerShell dans `C:\pfa\AegisZTna\AegisZTna\forensics` :
```powershell
.\scripts\deploy_to_azure_vm.ps1 -VmIp <FORENSIC_PUBLIC_IP> -SshKey "$HOME\.ssh\id_ed25519"
```
Ce script :
1. Empaquette `app/`, `scripts/` et `requirements.txt`
2. Installe les dépendances dans `/opt/aegis-forensics/.venv`
3. Démarre `aegis-forensics-api.service` (connecté à PostgreSQL local + Azure Blob WORM via Managed Identity)
4. Vérifie `/health` → tu dois voir `"status":"ok","archive_enabled":true,"database_dialect":"postgresql"` !

### Étape 4 — Récupérer les clés générées sur la VM
Les 3 clés (`HOST_INGEST_KEY`, `ZTNA_INGEST_KEY`, `INVESTIGATOR_KEY`) ont été générées automatiquement sur la VM (jamais stockées dans Git) :
```powershell
ssh -i "$HOME\.ssh\id_ed25519" azureuser@<FORENSIC_PUBLIC_IP> "sudo cat /etc/aegis-forensics/forensics.env"
```

### Étape 5 — Ouvrir le Dashboard et vérifier l'archivage Azure Blob
1. Ouvre `https://<FORENSIC_PUBLIC_IP>` dans ton navigateur (accepte le certificat auto-signé pour le labo PFA).
2. Colle `INVESTIGATOR_KEY` dans le champ prévu.
3. Pour tester l'ingestion et l'archivage WORM immédiatement depuis la VM Forensic :
   ```bash
   ssh -i ~/.ssh/id_ed25519 azureuser@<FORENSIC_PUBLIC_IP>
   sudo -u aegisforensic bash -c 'set -a; source /etc/aegis-forensics/forensics.env; set +a; /opt/aegis-forensics/.venv/bin/python /opt/aegis-forensics/scripts/mock_ztna.py'
   ```
4. Clique sur **Charger la chronologie** puis **Vérifier l'intégrité**.
5. Vérifie dans le portail Azure (ou via CLI) que les fichiers JSON ont bien été archivés dans le conteneur WORM `aegisztna-dev-audit-snapshots` !

### Étape 6 — Connecter la vraie Gateway ZTNA (sans toucher son binaire)
Si tu as accès SSH à la VM Gateway ZTNA (`aegisztna-dev-gateway-node-01`), copie le dossier `forensics/` dessus et exécute :
```bash
sudo API_URL="http://<FORENSIC_PRIVATE_IP>:8000" \
     ZTNA_INGEST_KEY="<ZTNA_INGEST_KEY>" \
     bash forensics/scripts/install_gateway_bridge.sh
```
Le service `aegis-ztna-log-bridge.service` lit les logs `[AUDIT]` de `aegisztna-gateway.service` en lecture seule et envoie les vrais événements (`session.started`, `auth.failure`, `access.denied`, `gateway.draining`, etc.) vers ta VM Forensic — **sans modifier ni redémarrer la Gateway ZTNA**.

---

## 4. Test local sur Windows (avant même d'aller sur Azure)

```powershell
cd C:\pfa\AegisZTna\AegisZTna\forensics
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts\init_config.py
python -m pytest -v
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Ouvre `http://127.0.0.1:8000` avec `INVESTIGATOR_KEY` (dans `.env`), et dans un 2e terminal lance `python scripts\mock_ztna.py` ou teste le pont sur un fichier de log ZTNA avec `python scripts\ztna_log_bridge.py --file gateway.log`.
