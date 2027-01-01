"""Optional Azure Blob backup for each evidence record, using Azure Managed Identity / Entra ID.

Supports User-Assigned Managed Identity (via AZURE_CLIENT_ID, e.g. aegisztna-dev-auditor-mi),
System-Assigned Managed Identity, or local Azure CLI (`az login`) via DefaultAzureCredential.
Never uses Storage Account shared keys (compatible with shared_access_key_enabled = false).

Do not claim this alone is immutable or establishes legal chain of custody.
In AegisZTNA Azure infrastructure, the target container has versioning and WORM immutability enabled.
"""
import json
from threading import Lock
from app.config import BLOB_ACCOUNT_URL, BLOB_CONTAINER, AZURE_CLIENT_ID

_client_lock = Lock()
_cached_key = None
_cached_service = None


def is_enabled():
    return bool(BLOB_ACCOUNT_URL and BLOB_CONTAINER)


def _get_blob_service():
    global _cached_key, _cached_service
    key = (BLOB_ACCOUNT_URL, AZURE_CLIENT_ID)
    with _client_lock:
        if _cached_service is not None and _cached_key == key:
            return _cached_service
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import BlobServiceClient

        cred_kwargs = {}
        if AZURE_CLIENT_ID:
            cred_kwargs['managed_identity_client_id'] = AZURE_CLIENT_ID
        # Azure CLI auth locally / User- or System-Assigned Managed Identity in Azure.
        credential = DefaultAzureCredential(**cred_kwargs)
        _cached_service = BlobServiceClient(account_url=BLOB_ACCOUNT_URL, credential=credential)
        _cached_key = key
        return _cached_service


def upload_evidence(record):
    if not is_enabled():
        return False
    from azure.storage.blob import ContentSettings

    service = _get_blob_service()
    day = record['recorded_at'].date().isoformat()
    name = f"{record['tenant_id']}/{day}/{record['event_id']}.json"
    body = {k: (v.isoformat() if hasattr(v, 'isoformat') else v)
            for k, v in record.items() if k not in {'archive_status', 'id'}}
    blob = service.get_blob_client(container=BLOB_CONTAINER, blob=name)
    try:
        blob.upload_blob(json.dumps(body, ensure_ascii=False, sort_keys=True),
                         overwrite=False, content_settings=ContentSettings(content_type='application/json'))
    except Exception as exc:
        # A retry should treat an already-existing evidence blob as idempotent.
        from azure.core.exceptions import ResourceExistsError
        if not isinstance(exc, ResourceExistsError):
            raise
    return True
