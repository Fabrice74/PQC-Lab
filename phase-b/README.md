# Phase B du lab : certificats ML-DSA

Trois sites de démonstration servis par le nginx du VPS, à côté de `www` et `pqc` :

| Site | Certificat | Émis par |
|---|---|---|
| `mldsa.zogzog.xyz` | ML-DSA-65 seul | PKI interne |
| `dual.zogzog.xyz` | ECDSA P-384 et ML-DSA-65 | Let's Encrypt et PKI interne |
| `acme-pqc.zogzog.xyz` | ML-DSA-65, 24 heures | CA de test Smallstep, en ACME |

- `compose.yaml` : les outils lancés à la demande en conteneurs (lego et la PKI). Aucun conteneur permanent, aucun port publié.
- `nginx/` : sites à copier dans `/etc/nginx/sites-available/`.
- `pki/` : configuration OpenSSL et script de la PKI ML-DSA.
- `scripts/` : renouvellement et supervision. `systemd/` : timers qui les lancent.
- `data/` et `secrets/` : clés, certificats, identifiants. Créés sur le VPS, jamais versionnés.

nginx et certbot restent ceux d'Ubuntu. Procédure complète : runbook phase B.
