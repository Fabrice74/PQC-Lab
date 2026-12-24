#!/usr/bin/env bash
# PKI ML-DSA du lab. S'exécute DANS le conteneur "pki" (sans réseau), dossier courant /data.
#   pki.sh racine              : crée la clé et le certificat racine (ML-DSA-87, 20 ans)
#   pki.sh emettrice           : crée l'AC émettrice (ML-DSA-65, 5 ans), signée par la racine
#   pki.sh serveur NOM [JOURS] : émet un certificat serveur ML-DSA-65 (7 jours par défaut)
set -euo pipefail          # arrête le script à la première erreur ou variable non définie
umask 077                  # tout fichier créé n'est lisible que par son propriétaire

serial() { echo "0x$(openssl rand -hex 16)"; }   # numéro de série aléatoire de 128 bits

case "${1:-}" in
  racine)
    mkdir -p racine
    # Clé privée ML-DSA-87, chiffrée en AES-256 : OpenSSL demande une phrase de passe
    openssl genpkey -algorithm ML-DSA-87 -aes-256-cbc -out racine/racine.key
    # Certificat auto-signé : -x509 produit un certificat au lieu d'une demande
    openssl req -new -x509 -key racine/racine.key -config /pki/racine.cnf \
      -extensions v3_racine -days 7300 -out racine/racine.crt
    chmod 644 racine/racine.crt          # le certificat est public
    ;;
  emettrice)
    mkdir -p emettrice
    # Clé de l'AC émettrice, NON chiffrée : elle doit signer sans intervention humaine
    openssl genpkey -algorithm ML-DSA-65 -out emettrice/emettrice.key
    openssl req -new -key emettrice/emettrice.key -config /pki/emettrice.cnf -out emettrice/emettrice.csr
    # La racine signe : c'est ELLE qui fixe les extensions (fichier racine.cnf), pas le demandeur
    openssl x509 -req -in emettrice/emettrice.csr -CA racine/racine.crt -CAkey racine/racine.key \
      -extfile /pki/racine.cnf -extensions v3_emettrice -days 1825 -set_serial "$(serial)" \
      -out emettrice/emettrice.crt
    chmod 644 emettrice/emettrice.crt
    ;;
  serveur)
    export NOM="${2:?indique le nom DNS, ex. mldsa.zogzog.xyz}"
    JOURS="${3:-7}"
    D="serveurs/$NOM"; mkdir -p "$D"
    # Nouvelle clé à chaque émission (pas de réutilisation de clé)
    openssl genpkey -algorithm ML-DSA-65 -out "$D/privkey.pem.new"
    openssl req -new -key "$D/privkey.pem.new" -config /pki/serveur.cnf -out "$D/req.csr"
    openssl x509 -req -in "$D/req.csr" -CA emettrice/emettrice.crt -CAkey emettrice/emettrice.key \
      -extfile /pki/serveur.cnf -extensions v3_serveur -days "$JOURS" -set_serial "$(serial)" \
      -out "$D/cert.pem.new"
    # Contrôle avant mise en service : la chaîne doit être valide jusqu'à la racine
    openssl verify -CAfile racine/racine.crt -untrusted emettrice/emettrice.crt "$D/cert.pem.new"
    cat "$D/cert.pem.new" emettrice/emettrice.crt > "$D/fullchain.pem.new"
    chmod 644 "$D/cert.pem.new" "$D/fullchain.pem.new"
    # Remplacement atomique (mv) : nginx ne lit jamais un fichier à moitié écrit
    mv "$D/privkey.pem.new"   "$D/privkey.pem"
    mv "$D/cert.pem.new"      "$D/cert.pem"
    mv "$D/fullchain.pem.new" "$D/fullchain.pem"
    echo "Émis : $D/cert.pem, valable $JOURS jours"
    ;;
  *)
    echo "Usage : pki.sh racine | emettrice | serveur NOM [JOURS]" >&2; exit 1 ;;
esac
