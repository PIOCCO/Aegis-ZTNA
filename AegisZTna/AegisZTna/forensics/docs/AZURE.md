# Déploiement sur Microsoft Azure (guide PFA)

**Important : le code est préparé pour Azure, mais ce dépôt n'est pas déployé automatiquement.** Tu dois utiliser ton propre abonnement, définir les ressources et prendre en compte les coûts et les autorisations de ton université.

## Schéma cible

```text
Linux Azure VM (ressource protégée + agent forensic)
                   │ HTTPS / API token (prototype)
                   ▼
Azure Container Apps — API FastAPI forensic
       ├── Azure Database for PostgreSQL Flexible Server (événements)
       └── Azure Blob Storage (copies de preuves JSON)
                   │
            Enquêteur (dashboard)
```

Sur ton PC, SQLite est utilisé par défaut. Sur Container Apps, **obligatoire** de remplacer `DATABASE_URL` par un PostgreSQL externe : les disques de conteneurs peuvent être éphémères. Ne jamais utiliser de SQLite pour l'API de production dans Container Apps.

## Préparation

1. Créer un Resource Group Azure pour le PFA (ex. `rg-aegis-pfa`).
2. Créer une VM Ubuntu de test. Installer Python, créer un dossier non sensible à surveiller. Utiliser l'agent `scripts/host_agent.py` sur cette VM.
3. Créer **Azure Database for PostgreSQL Flexible Server**, une base `aegis`, et un utilisateur dédié. Utiliser réseau privé quand possible et TLS avec vérification du certificat (`sslmode=verify-full`).
4. Créer un compte Azure Storage privé (Blob Storage) et un conteneur `aegis-evidence` (aucun accès public). Pour des propriétés de conservation fortes, configurer séparément versioning et politique d'immuabilité/retention appropriée aux règles de ton labo.
5. Construire l'image Docker fournie et la déployer dans **Azure Container Apps**, avec ingress HTTPS limité aux clients autorisés. L'API écoute le port `8000`.
6. Définir des secrets de l'application Azure : `HOST_INGEST_KEY`, `ZTNA_INGEST_KEY`, `INVESTIGATOR_KEY` (valeurs générées, toutes différentes) ; `FORENSIC_TENANT_ID=pfa-demo` ; `DATABASE_URL` PostgreSQL. Utiliser les secrets Container Apps / Key Vault, jamais des clés dans Git.
7. Activer l'identité managée de Container Apps, lui attribuer le rôle **Storage Blob Data Contributor** sur le conteneur ou le stockage. Puis définir `AZURE_BLOB_ACCOUNT_URL=https://<account>.blob.core.windows.net` et `AZURE_BLOB_CONTAINER=aegis-evidence`. L'auth Python utilise `DefaultAzureCredential` (pas de clé de compte stockée dans le code).
8. Sur la VM, définir `API_URL=https://<ton-service>` et la clé dédiée `HOST_INGEST_KEY`; démarrer le collecteur.
9. Vérifier `/health`, l'ingestion, le tableau de bord, `/api/v1/verify` et la création d'objets dans le conteneur Blob.

## Exemple de commande Azure CLI (préparation uniquement)

```bash
az login
az group create --name rg-aegis-pfa --location francecentral
# Depuis le dossier racine du projet, après configuration de la base et des secrets :
# az containerapp up --name aegis-forensic-api --resource-group rg-aegis-pfa \
#   --location francecentral --source . --ingress external --target-port 8000
```

La commande `az containerapp up` est présentée pour référence, **ne pas l'exécuter tant que les secrets, le réseau et la base PostgreSQL ne sont pas configurés**. Un ingress `external` expose un point d'entrée sur Internet ; cela ne convient qu'avec HTTPS, authentification renforcée, et des restrictions d'accès configurées. Pour un projet universitaire, une approche plus simple et moins exposée peut être une VM privée avec un tunnel de développement.

## Sécurité et état réel

- Ne pas utiliser une clé API partagée en production : ajouter l'identité par nœud / mTLS et rotation des secrets.
- Ne pas supposer qu'un hash SHA-256 seul prouve l'absence d'altération. Ancrer le dernier hash hors de la base et protéger les preuves (immutabilité, journaux d'accès, horloge, rétention, sauvegardes).
- L'archivage Blob est réalisé *après* commit DB ; si Azure est momentanément indisponible, l'événement reste en DB avec `archive_status=failed`. Relancer `python -m scripts.retry_archive` avec les identifiants Azure pour réessayer.
- Stocker seulement des métadonnées nécessaires ; ne jamais exfiltrer le contenu des fichiers pour une démo.
- Actuellement : **pas de ressources Azure créées, pas de validation d'un déploiement réel**.

## Documentation Microsoft

- Azure Blob Storage Python / DefaultAzureCredential : https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-upload-python
- Azure Container Apps (`az containerapp up`) : https://learn.microsoft.com/en-us/azure/container-apps/containerapp-up
- Azure PostgreSQL Flexible Server / TLS : https://learn.microsoft.com/en-us/azure/postgresql/security/security-tls-how-to-connect
