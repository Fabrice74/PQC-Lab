"""Lit le certificat du site comme le ferait n'importe quel visiteur.

La sonde se connecte à nginx en local et regarde le certificat présenté. Elle n'a donc
besoin d'AUCUN droit sur /etc/letsencrypt : ni le certificat, ni surtout la clé privée.
"""
import datetime
import socket
import ssl
import threading
import time

OID_CLES = {"1.2.840.113549.1.1.1": "RSA", "1.3.101.112": "Ed25519",
            "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
            "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
OID_COURBES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}
OID_SIGNATURES = {"1.2.840.113549.1.1.11": "RSA avec SHA-256", "1.2.840.113549.1.1.12": "RSA avec SHA-384",
                  "1.2.840.10045.4.3.2": "ECDSA avec SHA-256", "1.2.840.10045.4.3.3": "ECDSA avec SHA-384",
                  "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
                  "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
# En TLS 1.3, la courbe de la clé ECDSA impose l'algorithme de CertificateVerify (RFC 8446, 4.2.3)
SIGNATURE_TLS13 = {"P-256": "ecdsa_secp256r1_sha256", "P-384": "ecdsa_secp384r1_sha384",
                   "P-521": "ecdsa_secp521r1_sha512"}


def _elements(der):
    """Parcourt les éléments DER successifs : (étiquette, contenu)."""
    i = 0
    while i < len(der):
        etiquette, n = der[i], der[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(der[i:i + k], "big")
            i += k
        yield etiquette, der[i:i + n]
        i += n


def _oid(o):
    valeurs, v = [], 0
    for x in o:
        v = v << 7 | x & 0x7F
        if not x & 0x80:
            valeurs.append(v)
            v = 0
    a = min(valeurs[0] // 40, 2)
    return ".".join(map(str, [a, valeurs[0] - 40 * a] + valeurs[1:]))


def _nom(der):
    r = {}
    for _, rdn in _elements(der):
        for _, attribut in _elements(rdn):
            (_, oid), (_, valeur) = list(_elements(attribut))[:2]
            cle = {"2.5.4.3": "CN", "2.5.4.10": "O"}.get(_oid(oid))
            if cle:
                r[cle] = valeur.decode("utf-8", "replace")
    return r


def _date(etiquette, valeur):
    s = valeur.decode("ascii")
    if etiquette == 0x17:                        # UTCTime : année sur 2 chiffres
        s = ("20" if int(s[:2]) < 50 else "19") + s
    return datetime.datetime.strptime(s, "%Y%m%d%H%M%SZ").strftime("%Y-%m-%d")


def lit_certificat(der):
    certificat = next(_elements(der))[1]
    (_, tbs), (_, algo), _ = list(_elements(certificat))
    champs = list(_elements(tbs))
    if champs[0][0] == 0xA0:                     # numéro de version, facultatif
        champs = champs[1:]
    _, _, emetteur, validite, sujet, cle = champs[:6]
    debut, fin = list(_elements(validite[1]))
    (_, algo_cle), (_, bits) = list(_elements(cle[1]))
    ids = [_oid(v) for t, v in _elements(algo_cle) if t == 6]
    genre, courbe = OID_CLES.get(ids[0], ids[0]), None
    if ids[0] == "1.2.840.10045.2.1":
        courbe = OID_COURBES.get(ids[1], ids[1])
        genre = "ECDSA " + courbe
    elif genre == "RSA":
        module = next(_elements(next(_elements(bits[1:]))[1]))[1]
        genre = f"RSA {len(module.lstrip(bytes(1))) * 8} bits"
    signature = _oid(next(_elements(algo))[1])
    return {"taille": len(der), "sujet": _nom(sujet[1]), "emetteur": _nom(emetteur[1]),
            "debut": _date(*debut), "fin": _date(*fin), "cle": genre,
            "signe_par": OID_SIGNATURES.get(signature, signature),
            "signature_tls": SIGNATURE_TLS13.get(courbe), "pqc": genre.startswith("ML-DSA")}


class Certificat:
    """Garde le certificat en mémoire et le relit toutes les 10 minutes (renouvellement certbot)."""

    def __init__(self, nom, port):
        self.nom, self.port, self.lu_a, self.valeur, self.verrou = nom, port, -1e9, None, threading.Lock()

    def lire(self):
        with self.verrou:
            if time.monotonic() - self.lu_a > 600:
                self.lu_a = time.monotonic()
                try:
                    # Pas de vérification : on décrit ce que nginx envoie, on ne lui fait pas confiance
                    ctx = ssl.create_default_context()
                    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                    with socket.create_connection(("127.0.0.1", self.port), 3) as s, \
                            ctx.wrap_socket(s, server_hostname=self.nom) as t:
                        chaine = t.get_unverified_chain()
                    self.valeur = [lit_certificat(c) for c in chaine]
                except (OSError, ValueError, IndexError, StopIteration) as err:
                    print("certificat illisible :", err, flush=True)
                    self.lu_a = time.monotonic() - 570   # nouvel essai dans 30 s
            return self.valeur
