#!/usr/bin/env bash
# Renouvelle les certificats ML-DSA du lab, puis recharge nginx. Lancé par le timer systemd.
# Les certificats Let's Encrypt (www, pqc, dual) ne passent pas ici : certbot.timer s'en charge.
set -uo pipefail                       # pas de -e : un échec ne doit pas empêcher les autres renouvellements
cd /opt/pqc-lab/phase-b || exit 1
echec=0

echo "== 1. PKI interne ML-DSA (réémission si moins de 3 jours de validité)"
for nom in mldsa.zogzog.xyz dual.zogzog.xyz; do
  crt="data/pki/serveurs/$nom/cert.pem"
  # -checkend N : code retour 0 si le certificat est encore valable dans N secondes
  if openssl x509 -in "$crt" -noout -checkend $((3*86400)) >/dev/null; then
    echo "$nom : encore valable plus de 3 jours, rien à faire"
  else
    docker compose run --rm -T pki bash /pki/pki.sh serveur "$nom" 7 || echec=1
  fi
done

echo "== 2. ACME ML-DSA (lego, CA de test Smallstep)"
# run : obtient OU renouvelle ; lego décide seul s'il est temps (environ à mi-vie pour un certificat court)
docker compose run --rm -T lego run \
  --server https://pq-test-ca.pqc.step.toys/acme/acme/directory \
  --email "$(cat secrets/acme-email)" --accept-tos \
  --dns ovh --key-type MLDSA65 -d acme-pqc.zogzog.xyz || echec=1

echo "== 3. Rechargement de nginx"
# nginx -t d'abord : ce nginx sert aussi www et pqc, on ne le recharge jamais avec un fichier invalide
# reload : nouveaux workers avec les nouveaux certificats, les anciens finissent leurs connexions
nginx -t && systemctl reload nginx || echec=1

exit $echec                            # code non nul = le service systemd est marqué en échec
