"""Lit la vraie configuration nginx du site et n'en publie qu'une liste blanche."""
import re

# Seules ces directives sont publiées. Chemins, clés, adresses internes : jamais.
PUBLIABLES = ("http2", "ssl_protocols", "ssl_ciphers", "ssl_prefer_server_ciphers", "ssl_ecdh_curve",
              "ssl_conf_command", "ssl_session_cache", "ssl_session_timeout", "ssl_session_tickets", "ssl_early_data")


def lire(fichiers):
    trouvees = {}
    for chemin in fichiers:
        try:
            with open(chemin, encoding="utf-8") as f:
                texte = re.sub(r"(?m)(^|\s)#.*$", "", f.read())
        except OSError as err:
            print("configuration illisible :", err, flush=True)
            continue
        for nom, valeur in re.findall(r"(?m)^\s*(\w+)\s+([^;{}]+);", texte):
            if nom in PUBLIABLES:
                trouvees[nom] = " ".join(valeur.split()).strip("\"'")
    return [{"nom": n, "valeur": trouvees.get(n)} for n in PUBLIABLES if n in trouvees or n in ("ssl_ecdh_curve", "ssl_early_data")]
