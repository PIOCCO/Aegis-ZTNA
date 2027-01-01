# Contrat d'intégration ZTNA (Go) ↔ Forensic (Python)

Cette intégration peut être préparée **avant la livraison du code Go**.

## Quand déclencher l'événement

Le gateway Go peut émettre les événements `auth.success`, `auth.failure`, `access.allowed`, `access.denied`, `session.started`, `session.ended`, `lease.revoked`, `policy.denied`, `tunnel.replay_dropped`. Ils doivent correspondre à des faits observables, pas à des déductions ou des événements de démonstration.

Émettre également les identifiants stables `session_id`, `user_id`, `resource_id` disponibles. La session AEGIS peut avoir son propre `LeaseID` : le passer via `details.lease_id` si disponible. Ne jamais mettre de secrets, jetons, clés, certificats privés ou contenu de trafic dans `details`.

## Schéma de l'événement HTTP

`POST https://<forensic-api>/api/v1/events`

Headers : `X-API-Key: <ZTNA_INGEST_KEY>` et `Content-Type: application/json`.

```json
{
  "event_id": "cc8f1322-8d16-41df-b7d7-8ad42315c00c",
  "source_type": "ztna-gateway",
  "source_id": "gateway-01",
  "event_type": "access.allowed",
  "event_time": "2026-12-02T12:10:00Z",
  "user_id": "user-01",
  "session_id": "session-77",
  "resource_id": "linux-vm-demo",
  "simulated": false,
  "details": {
    "lease_id": "lease-77",
    "policy_id": "policy-12",
    "protocol": "ssh"
  }
}
```

`event_id` doit être unique et stable pendant les retries. Les doubles soumissions avec la même charge ne créent pas de seconde preuve. Une charge modifiée avec le même `event_id` est refusée (`409`). Le serveur fixe le `tenant_id` depuis sa configuration et ignore toute valeur cliente.

## Cohérence de l'architecture du PFA

- **Go ZTNA** : PDP/PIP/PAP, baux Ed25519, UDP anti-rejeu, orchestration des nœuds.
- **Gateway forensic pipeline** : publication d'événements ZTNA via HTTP/mTLS à terme ; aucune capture des paquets déchiffrés requise pour ce MVP.
- **Host forensic agent** : événements du serveur Linux (observations indépendantes de ZTNA).
- **Evidence system** : ingestion, stockage, chronologie et contrôle d'intégrité (ce projet).
- **Phase IA** : reste séparée ; peut lire la chronologie sans droits de modification.

## Limites de corrélation

L'agent de surveillance de fichiers ne connaît pas l'utilisateur responsable d'une modification. Ne jamais prétendre attribuer un fichier modifié à la session ZTNA uniquement parce que les heures sont proches. Pour prouver une attribution, ajouter `auditd` avec UID/session/process, ou utiliser une vraie instrumentation de processus validée.

## Travail nécessaire avec le binôme

1. Convenir du contrat JSON et du transport (prévoir mTLS dans le vrai système).
2. Ajouter un publisher dans le gateway Go et des retries/buffering si l'API est inaccessible.
3. Assurer la synchronisation des horloges de la VM, du control plane et des gateways (NTP).
4. Protéger et définir les droits d'accès aux événements de chaque tenant.
5. Tester un scénario de bout en bout : autorisation → SSH → action hôte → timeline.
