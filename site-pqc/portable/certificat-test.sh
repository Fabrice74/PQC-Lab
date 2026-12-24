#!/bin/sh
# Crée un certificat de test autosigné pour NOM_SITE. S'exécute dans le conteneur « certificat ».
set -eu
umask 077                                        # la clé n'est lisible que par son propriétaire
cd /certificats
# Ne jamais écraser un certificat existant : il peut venir d'une vraie autorité
if [ -e privkey.pem ] || [ -e fullchain.pem ]; then
  echo "Il y a déjà un certificat dans certificats/ : supprime-le d'abord si tu veux en créer un autre." >&2
  exit 1
fi
# -x509 : certificat au lieu d'une demande ; -nodes : clé non chiffrée, nginx doit la lire sans mot de passe
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 90 \
  -subj "/CN=$NOM_SITE" -addext "subjectAltName=DNS:$NOM_SITE" \
  -keyout privkey.pem -out fullchain.pem
chmod 644 fullchain.pem                          # le certificat est public
openssl x509 -in fullchain.pem -noout -subject -enddate
