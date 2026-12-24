# pqc.zogzog.xyz : la page qui explique ta session TLS

| Dossier | Contenu | Destination sur le VPS |
|---|---|---|
| `web/` | La page (HTML, CSS, JS, polices, exemples enregistrés) | `/var/www/pqc/` |
| `sonde/` | Capture passive et décodage TLS (Python standard, aucune dépendance) | `/opt/sonde-tls/` |
| `nginx/` | Site HTTP, site HTTPS, limite de requêtes | `/etc/nginx/` |
| `systemd/` | Service durci de la sonde ; tâche et minuteur de mise à jour | `/etc/systemd/system/` (copie pour la sonde, liens pour la mise à jour) |
| `mettre-a-jour.sh` | Mise à jour du VPS depuis ce dépôt | reste ici |
| `portable/` | La même page en conteneurs, pour un autre serveur ([mode d'emploi](portable/LISEZMOI.md)) | pas utilisé sur le VPS |
| `tests/` | `python3 -m unittest discover -s tests` | reste ici |

## Mettre à jour le site

```bash
# Une seule fois : copie le dépôt sur le VPS (public, donc sans clé ni mot de passe)
sudo git clone https://github.com/Fabrice74/PQC-Lab.git /opt/pqc-lab

# Une seule fois : déclare la tâche, puis active le minuteur qui la lance toutes les 2 minutes
sudo systemctl link /opt/pqc-lab/site-pqc/systemd/maj-site-pqc.service
sudo systemctl enable --now /opt/pqc-lab/site-pqc/systemd/maj-site-pqc.timer
```

Ensuite, fusionner dans `main` suffit : le VPS installe la nouvelle version tout seul.

```bash
# Voir ce qui a été installé ou refusé
sudo journalctl -u maj-site-pqc -n 30 --no-pager

# Suspendre, puis reprendre le déploiement automatique
sudo systemctl disable --now maj-site-pqc.timer
sudo systemctl enable --now /opt/pqc-lab/site-pqc/systemd/maj-site-pqc.timer

# Mettre à jour à la main, avec confirmation
sudo /opt/pqc-lab/site-pqc/mettre-a-jour.sh
```

**Attention** : tout ce qui arrive dans `main` est exécuté en root sur le VPS. Un accès en écriture au dépôt
équivaut à un accès root au serveur : double authentification obligatoire sur le compte GitHub.

Si nginx, la sonde ou la page ne répondent plus après l'installation, le script remet la version
précédente. Les cinq dernières sauvegardes restent dans `/var/backups/site-pqc/`.
Une version refusée n'est pas réessayée : il faut fusionner une correction.

La version en ligne est affichée en bas de page. Le script l'écrit dans `/var/www/pqc/version.json`.

## Modifier les textes

La page est en français et en anglais ([lien direct vers l'anglais](https://pqc.zogzog.xyz/?lang=en)). Dans `web/page.js`, les deux
textes sont côte à côte : `L("français", "English")`. Les textes fixes sont dans `web/index.html`, avec
`lang="fr"` et `lang="en"`. Les exemples ont `titre_en` et `detail_en` dans `web/exemples.json`.

## Règle de sécurité

Ne jamais publier ici de clé privée, de mot de passe ni d'identifiant d'API : le dépôt est public.
Les certificats restent dans `/etc/letsencrypt`, sur le VPS.

Première installation : runbook « Lab PQC : runbook du site pqc.zogzog.xyz ».
Polices Inter Tight et JetBrains Mono sous licence OFL 1.1 (`web/polices/LICENCES-OFL.txt`).
