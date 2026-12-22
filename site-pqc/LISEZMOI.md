# pqc.zogzog.xyz : la page qui explique ta session TLS

| Dossier | Contenu | Destination sur le VPS |
|---|---|---|
| `web/` | La page (HTML, CSS, JS, polices, exemples enregistrés) | `/var/www/pqc/` |
| `sonde/` | Capture passive et décodage TLS (Python standard, aucune dépendance) | `/opt/sonde-tls/` |
| `nginx/` | Site HTTP, site HTTPS, limite de requêtes | `/etc/nginx/` |
| `systemd/` | Service durci de la sonde | `/etc/systemd/system/` |
| `mettre-a-jour.sh` | Mise à jour du VPS depuis ce dépôt | reste ici |
| `tests/` | `python3 -m unittest discover -s tests` | reste ici |

## Mettre à jour le site

```bash
# Une seule fois : copie le dépôt sur le VPS (public, donc sans clé ni mot de passe)
sudo git clone https://github.com/Fabrice74/PQC-Lab.git /opt/pqc-lab

# À chaque mise à jour : récupère, montre les différences, demande confirmation, teste, installe
sudo /opt/pqc-lab/site-pqc/mettre-a-jour.sh
```

Si nginx, la sonde ou la page ne répondent plus après l'installation, le script remet la version
précédente. Les cinq dernières sauvegardes restent dans `/var/backups/site-pqc/`.
Une mise à jour du script lui-même ne sert qu'au lancement suivant.

Ne jamais publier ici de clé privée, de mot de passe ni d'identifiant d'API : le dépôt est public.
Les certificats restent dans `/etc/letsencrypt`, sur le VPS.

Première installation : runbook « Lab PQC : runbook du site pqc.zogzog.xyz ».
Polices Inter Tight et JetBrains Mono sous licence OFL 1.1 (`web/polices/LICENCES-OFL.txt`).
