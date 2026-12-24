# La page d'inspection TLS sur un autre serveur

Lance la même page que [pqc.zogzog.xyz](https://pqc.zogzog.xyz) sur n'importe quel serveur **Linux** avec Docker :
lab interne, démo client, autre VPS. L'OpenSSL du serveur n'a pas d'importance, celui des conteneurs est utilisé.

Le site public ne se sert pas de ce dossier : il reste installé directement sur le VPS, avec `mettre-a-jour.sh`.

## Installer

Il faut Docker Engine avec Compose ([doc Docker](https://docs.docker.com/engine/install/)), un nom DNS qui pointe
vers le serveur (ou une ligne dans le fichier `hosts` du poste client) et un port libre.

```bash
git clone https://github.com/Fabrice74/PQC-Lab.git
cd PQC-Lab/site-pqc/portable

# Crée ta configuration, puis indique le nom du site et le port
cp .env.exemple .env
nano .env

# Certificat de test autosigné, valable 90 jours (le navigateur affichera un avertissement)
#   run --rm : lance l'outil, puis supprime son conteneur
sudo docker compose run --rm certificat

# Démarre tout en arrière-plan (-d), puis montre l'état : trois conteneurs « Up »
sudo docker compose up -d
sudo docker compose ps
```

Ouvre `https://NOM_SITE` (ou `https://NOM_SITE:PORT`). Utilise bien le nom indiqué dans `.env` : la sonde ignore
les connexions faites avec un autre nom ou avec l'adresse IP.

## Utiliser un vrai certificat

Remplace les deux fichiers de `certificats/`, puis recharge nginx :

| Fichier | Contenu |
|---|---|
| `fullchain.pem` | Certificat du serveur, suivi des intermédiaires |
| `privkey.pem` | Clé privée, non chiffrée |

```bash
# -t vérifie la configuration et le certificat ; le rechargement ne coupe pas les connexions
sudo docker compose exec nginx nginx -t && sudo docker compose exec nginx nginx -s reload
```

Le renouvellement n'est pas automatisé ici. La page peut afficher l'ancien certificat pendant dix minutes.

## Comment c'est fait

| Conteneur | Rôle | Droits |
|---|---|---|
| `reseau` | Porte la carte réseau partagée et le port publié | Aucun |
| `nginx` | Termine le TLS, sert la page | Ceux de l'image officielle |
| `sonde` | Lit une copie des paquets | `CAP_NET_RAW` seulement, disque en lecture seule |

La sonde partage la carte réseau virtuelle de nginx, pas celle du serveur : elle ne voit pas le reste du trafic.
`reseau` existe pour qu'un redémarrage de nginx ne laisse pas la sonde sur une carte disparue.

## Mettre à jour, arrêter

```bash
git pull                              # nouvelle version de la page et de la sonde
sudo docker compose pull              # nouvelles images, donc correctifs d'OpenSSL et de nginx
sudo docker compose up -d             # recrée les conteneurs dont l'image ou la configuration a changé
sudo docker compose restart           # relance la sonde et nginx avec les fichiers à jour

sudo docker compose down              # arrête et supprime les conteneurs ; .env et certificats/ restent
```

## Limites

- **Docker contourne UFW** : le port publié est ouvert même si UFW ne l'autorise pas
  ([doc Docker](https://docs.docker.com/engine/network/packet-filtering-firewalls/)).
- IPv4 seulement.
- Si un relais (répartiteur de charge, proxy) termine la connexion TCP devant nginx, les paquets décrits sont ceux du relais.
- Docker Desktop (Windows, macOS) et Podman n'ont pas été testés.
