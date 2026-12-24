#!/usr/bin/env bash
# Supervision : se connecte à chaque site COMME UN CLIENT et vérifie le certificat réellement servi
# (chaîne valide + temps restant). Envoie un e-mail s'il y a un problème.
set -uo pipefail
cd /opt/pqc-lab/phase-b || exit 1
DEST="$(cat secrets/alerte-destinataire)"     # adresse qui reçoit les alertes
RACINE_INTERNE=data/pki/racine/racine.crt
RACINE_STEP=data/confiance/step-pqc-test-root.crt
SYSTEME=/etc/ssl/certs/ca-certificates.crt    # magasin de confiance d'Ubuntu (Let's Encrypt inclus)
problemes=""

# verifier NOM SEUIL_HEURES FICHIER_RACINE [ALGORITHME]
#   ALGORITHME : seul algorithme de signature annoncé, pour choisir le certificat d'un site qui en a deux
verifier() {
  local nom=$1 seuil=$(( $2 * 3600 )) racine=$3 algo=${4:-} pem
  # s_client récupère le certificat servi ; -verify_return_error fait échouer si la chaîne est invalide
  pem=$(openssl s_client -connect 127.0.0.1:443 -servername "$nom" -CAfile "$racine" \
          -verify_return_error ${algo:+-sigalgs "$algo"} </dev/null 2>/dev/null | openssl x509 2>/dev/null)
  if [ -z "$pem" ]; then
    problemes+="$nom${algo:+ ($algo)} : connexion TLS ou vérification de chaîne en échec\n"; return
  fi
  if ! openssl x509 -noout -checkend "$seuil" <<<"$pem" >/dev/null; then
    problemes+="$nom${algo:+ ($algo)} : expire bientôt ($(openssl x509 -noout -enddate <<<"$pem"))\n"
  fi
  echo "OK  $nom${algo:+ ($algo)}  $(openssl x509 -noout -enddate <<<"$pem")"
}

# Seuils : bien au-delà du moment normal de renouvellement, donc une alerte = un renouvellement raté
verifier www.zogzog.xyz      480 "$SYSTEME"          # 20 jours (certbot renouvelle à ~30 jours)
verifier pqc.zogzog.xyz      480 "$SYSTEME"
verifier dual.zogzog.xyz     480 "$SYSTEME" ecdsa_secp384r1_sha384   # le certificat Let's Encrypt de dual
verifier dual.zogzog.xyz      48 "$RACINE_INTERNE" mldsa65           # son certificat ML-DSA
verifier mldsa.zogzog.xyz     48 "$RACINE_INTERNE"   # 2 jours (renouvellement à 3 jours)
verifier acme-pqc.zogzog.xyz   6 "$RACINE_STEP"      # 6 heures (certificat de 24 h renouvelé vers mi-vie)

if [ -n "$problemes" ]; then
  printf "Subject: [Lab PQC] alerte certificats\n\n%b" "$problemes" | msmtp "$DEST"
  printf "%b" "$problemes" >&2
  exit 1
fi
