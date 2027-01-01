# AEGIS — Digital Forensics MVP (PFA)

**Phase 4 indépendante de ZTNA, prête à recevoir plus tard les événements du gateway Go.**

Contenu du prototype :

- API FastAPI : `POST /api/v1/events` (ingestion authentifiée avec clés distinctes par source).
- Sources : `linux-host` (journal système et dossier de test) + `ztna-gateway` (**simulateur clairement étiqueté**).
- Conservation : SQLite pour démo locale, PostgreSQL pour Azure.
- Vérification : SHA-256 du JSON canonique et chaînage des événements (détecte des changements, ne garantit pas une preuve juridiquement incontestable).
- Tableau de bord : chronologie et vérification de chaîne, authentifié avec clé d'investigation.
- Option Azure : copie de chaque événement vers Azure Blob Storage via `DefaultAzureCredential`.

## Démarrage local en 5 minutes

Python 3.11+ conseillé, Windows/macOS/Linux pour l'API. Collecteur `journalctl` uniquement Linux.

```bash
cd aegis-forensics
python -m venv .venv
# Linux/macOS :
source .venv/bin/activate
# Windows PowerShell : .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/init_config.py
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Ouvrir `http://127.0.0.1:8000` et saisir la clé `INVESTIGATOR_KEY` contenue dans `.env` (NE PAS la partager).

Dans un **deuxième terminal**, pour la démo d'intégration sans le ZTNA :

```bash
cd aegis-forensics
source .venv/bin/activate  # Linux/macOS
python scripts/mock_ztna.py
```

Cliquer sur **Charger la chronologie**, puis **Vérifier l'intégrité**.

Pour une collecte **réelle** sur un système Linux de labo (avec autorisation) :

```bash
mkdir -p demo-files
python scripts/host_agent.py --watch-dir demo-files
# Dans un troisième terminal :
echo "essai PFA" > demo-files/exemple.txt
# Le tableau affiche un événement file.created (NON simulé).
```

Sur une VM Linux avec les permissions adéquates :

```bash
python scripts/host_agent.py --journal-once --minutes 10
```

L'agent journal filtre SSH/sudo/logind. Si aucun journal n'est visible, il ne crée pas de faux événement. Il faut en général être membre du groupe `systemd-journal` ou disposer d'un accès contrôlé aux journaux.

## Arborescence

```text
app/            API, base, intégrité, tableau web, archive Azure optionnelle
scripts/        config, simulateur ZTNA, agent Linux, reprise d'archives
tests/          tests de l'API
Dockerfile      image de l'API pour Azure Container Apps
docs/           branchement au ZTNA Go et installation Azure
```

## Commandes de vérification

```bash
python -m pytest -q
```

## Préparer le raccordement au ZTNA réel

Lire [docs/INTEGRATION.md](docs/INTEGRATION.md). Le développeur Go devra transmettre des événements du gateway dans le schéma JSON indiqué, par HTTPS et avec une clé d'ingestion réservée. La séparation entre `simulated=true` et `false` est obligatoire.

## Important : portée scientifique et sécurité

Prototype pédagogique, **pas un EDR ni une solution de forensique certifiée**. Ne pas collecter de fichiers sensibles sans accord. Un hash ne garantit pas à lui seul la chaîne de garde ; il faudra protéger la base et l'horloge, ancrer périodiquement l'empreinte finale hors du système, définir une rétention immuable et auditer les accès. Les clés API sont acceptables **uniquement pour un labo fermé**. Avant exposition Internet : authentification renforcée (mTLS / identités de service), HTTPS, contrôle réseau, audit, rotation des clés et protection des secrets. Ne jamais conserver SQLite local sur les réplicas éphémères Azure Container Apps.

## Ce qui est livré vs. pas livré

| Fonction | Statut |
|---|---|
| Ingestion API + chronologie + tests | Développée dans ce projet |
| Simulateur événements ZTNA | Développé, **données fictives** |
| Collecteur Linux (journal ciblé, fichiers de test) | Développé, dépend des permissions de la VM |
| Calcul et vérification SHA-256/chaîne | Développé, garanties limitées |
| Archivage Azure Blob | Code optionnel, non déployé et non testé sur Azure |
| Connexion PostgreSQL Azure | Prise en charge par SQLAlchemy, non testée sur Azure |
| ZTNA Go réel, sessions réelles, forensic eBPF | **Non intégré** |
| Conservation légale, preuve immuable, IA | **Non livré** |

Ce prototype couvre le début de la **phase 4** définie dans la présentation de ton binôme, non les phases antérieures qu'il développe.
