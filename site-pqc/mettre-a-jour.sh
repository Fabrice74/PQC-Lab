#!/usr/bin/env bash
# Met à jour pqc.zogzog.xyz sur le VPS à partir de ce dépôt.
#
#   sudo /opt/pqc-lab/site-pqc/mettre-a-jour.sh           à la main, avec confirmation
#   sudo /opt/pqc-lab/site-pqc/mettre-a-jour.sh --auto    sans question (minuteur maj-site-pqc.timer)
#
# 1. récupère la dernière version de la branche courante sur GitHub (git pull)
# 2. liste les fichiers qui diffèrent de ceux installés, et demande confirmation
# 3. lance les tests, sauvegarde l'existant, installe
# 4. vérifie nginx, la sonde et la page ; en cas d'échec, remet la version précédente
#
# En mode --auto, chaque commit n'est essayé qu'une fois : une version refusée attend un
# nouveau commit, et une retouche faite à la main sur le VPS tient jusqu'au prochain merge.
#
# Ne touche ni aux certificats, ni au site www. Le code est entièrement lu avant d'être
# exécuté (fonction principale) : git peut donc remplacer ce fichier pendant qu'il tourne.
set -euo pipefail
umask 022                                        # fichiers créés : modifiables par root seul

SITE=pqc.zogzog.xyz
SAUVEGARDES=/var/backups/site-pqc
ETAT=/var/lib/site-pqc/dernier-commit            # dernier commit essayé
GARDER=5                                         # nombre de sauvegardes conservées

# source dans le dépôt | destination sur le VPS (un « / » final désigne un dossier entier)
FICHIERS=(
  "web/|/var/www/pqc/"
  "sonde/|/opt/sonde-tls/"
  "nginx/pqc-limite.conf|/etc/nginx/conf.d/pqc-limite.conf"
  "nginx/zogzog-pqc-http|/etc/nginx/sites-available/zogzog-pqc-http"
  "nginx/zogzog-pqc|/etc/nginx/sites-available/zogzog-pqc"
  "systemd/sonde-tls.service|/etc/systemd/system/sonde-tls.service"
)

erreur() { echo "ERREUR : $*" >&2; exit 1; }

titre() { git -C "$ICI" log -1 --format='%h %s'; }

# Retient le commit essayé, pour que le mode --auto ne le rejoue pas
note() { mkdir -p "$(dirname "$ETAT")"; echo "$1" > "$ETAT"; }

# Écrit la version affichée en bas de page : commit installé et heure d'installation (UTC)
version() { printf '{"commit":"%s","installe":"%s"}\n' "$commit" "$(date -u +%FT%TZ)" > /var/www/pqc/version.json; }

# Compare le dépôt et le VPS (version.json n'existe que sur le VPS). Options supplémentaires de diff en arguments.
compare() {
  local l
  for l in "${FICHIERS[@]}"; do
    diff -r -N -x __pycache__ -x version.json "$@" "${l#*|}" "$ICI/${l%%|*}" || true
  done
}

# Remplace une destination par une source, avec des droits connus : root, lisible par tous
place() {
  local src=$1 dst=${2%/}
  if [[ -d $src ]]; then
    rm -rf "$dst.nouveau"
    cp -r --no-preserve=all "$src" "$dst.nouveau"
    chmod -R u=rwX,go=rX "$dst.nouveau"
    rm -rf "$dst"
    mv "$dst.nouveau" "$dst"
  else
    install -m 644 "$src" "$dst"
  fi
}

# Recharge les services, puis vérifie que tout répond
active() {
  nginx -t -q || return 1
  systemctl daemon-reload || return 1
  systemctl reload nginx || return 1
  systemctl restart sonde-tls || return 1
  local i
  for i in {1..10}; do
    sleep 1
    # --resolve : interroge nginx sur ce VPS sans dépendre du DNS ; -f : échoue si erreur HTTP
    if curl -fsS -m 5 http://127.0.0.1:8081/sante 2>/dev/null | grep -q '"ok": true' &&
       curl -fsS -m 5 -o /dev/null --resolve "$SITE:443:127.0.0.1" "https://$SITE/" 2>/dev/null &&
       curl -fsS -m 5 -o /dev/null --resolve "$SITE:443:127.0.0.1" "https://$SITE/api/session" 2>/dev/null
    then return 0; fi
  done
  return 1
}

restaure() {
  local l
  for l in "${FICHIERS[@]}"; do place "$1${l#*|}" "${l#*|}"; done
}

principale() {
  [[ $EUID -eq 0 ]] || erreur "à lancer avec sudo"
  ICI=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
  local l reponse copie avant commit auto=non
  case ${1:-} in
    --auto) auto=oui ;;
    "") ;;
    *) erreur "option inconnue : $1" ;;
  esac
  # Verrou : deux mises à jour ne peuvent pas se croiser ; -n : renonce au lieu d'attendre
  exec 9>/run/lock/maj-site-pqc
  flock -n 9 || erreur "une autre mise à jour est en cours"
  for l in "${FICHIERS[@]}"; do
    [[ -e ${l#*|} ]] || erreur "${l#*|} est absent : fais d'abord l'installation décrite dans le runbook"
  done

  # --ff-only : refuse de continuer si le dépôt du VPS et celui de GitHub ont divergé
  avant=$(git -C "$ICI" rev-parse HEAD)
  if [[ $auto = oui ]]; then
    git -C "$ICI" pull -q --ff-only
  else
    echo "== Récupération depuis GitHub"
    git -C "$ICI" pull --ff-only
  fi
  commit=$(git -C "$ICI" rev-parse HEAD)

  if [[ $auto = oui ]]; then
    # Le script a pu changer lui aussi : on repart avec sa nouvelle version
    [[ $commit = "$avant" ]] || exec "$ICI/mettre-a-jour.sh" --auto
    [[ $commit != "$(cat "$ETAT" 2>/dev/null)" ]] || return 0
  fi

  if [[ -z $(compare -q) ]]; then
    note "$commit"
    version
    echo "Aucun changement à installer : le site est déjà à jour ($(titre))."
    return
  fi
  echo "== Fichiers qui changent"
  compare -q
  while [[ $auto = non ]]; do
    read -rp "Installer ? [o = oui, d = voir le détail, autre = annuler] " reponse || reponse=""
    case $reponse in
      o|O) break ;;
      d|D) compare -u ;;
      *) echo "Annulé, rien n'a été installé."; return ;;
    esac
  done
  note "$commit"

  echo "== Tests"
  # Sans privilège : compte « nobody » ; -B : n'écrit pas de fichiers compilés
  (cd "$ICI" && runuser -u nobody -- python3 -B -m unittest discover -s tests) || erreur "tests en échec, rien n'a été installé"

  copie=$SAUVEGARDES/$(date +%Y%m%d-%H%M%S)
  echo "== Sauvegarde dans $copie"
  for l in "${FICHIERS[@]}"; do
    l=${l#*|}; l=${l%/}
    mkdir -p "$copie$(dirname "$l")"
    cp -a "$l" "$copie$l"
  done

  echo "== Installation"
  # Dans un « if », bash n'arrête pas sur erreur : chaque échec est donc testé explicitement
  if installe && active; then
    echo "OK : https://$SITE est à jour ($(titre))"
    # Ne garde que les sauvegardes les plus récentes
    find "$SAUVEGARDES" -mindepth 1 -maxdepth 1 -type d | sort | head -n -"$GARDER" | xargs -r rm -rf
  else
    echo "ÉCHEC : retour à la version précédente" >&2
    restaure "$copie"
    active || erreur "le retour arrière n'a pas suffi. Regarde : nginx -t ; journalctl -u sonde-tls -n 30"
    erreur "nouvelle version refusée, l'ancienne est de nouveau en ligne"
  fi
}

installe() {
  local l
  for l in "${FICHIERS[@]}"; do place "$ICI/${l%%|*}" "${l#*|}" || return 1; done
  version
}

principale "$@"
