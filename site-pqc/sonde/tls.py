"""Décodage TLS : lit les messages de la poignée de main qui circulent EN CLAIR.

Aucune clé n'est utilisée ici. On ne voit donc que ce que verrait Wireshark
sans fichier de secrets : ClientHello, ServerHello, et la taille du reste.
Références : RFC 8446 (TLS 1.3), RFC 10024 (hybrides ECDHE + ML-KEM).
"""
import hashlib

VERSIONS = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}

# Registre IANA « TLS Supported Groups »
GROUPES = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "X25519", 0x001E: "X448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
GROUPES_PQC = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399}

# Registre IANA « TLS Cipher Suites » (les suites que proposent les clients courants)
SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256", 0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}

# Registre IANA « TLS SignatureScheme »
SIGNATURES = {
    0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1",
    0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
    # Anciens couples hachage + signature de TLS 1.2 (RFC 5246, 7.4.1.4.1)
    0x0202: "dsa_sha1", 0x0301: "rsa_pkcs1_sha224", 0x0302: "dsa_sha224", 0x0303: "ecdsa_sha224",
    0x0402: "dsa_sha256", 0x0502: "dsa_sha384", 0x0602: "dsa_sha512",
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519", 0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256", 0x080A: "rsa_pss_pss_sha384", 0x080B: "rsa_pss_pss_sha512",
    0x081A: "ecdsa_brainpoolP256r1tls13_sha256", 0x081B: "ecdsa_brainpoolP384r1tls13_sha384",
    0x081C: "ecdsa_brainpoolP512r1tls13_sha512",
    0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87",
}
SIGNATURES_PQC = {0x0904, 0x0905, 0x0906}

# Registre IANA « TLS ExtensionType Values », sauf 0xCA34 : numéro provisoire défini par BoringSSL
# pour draft-ietf-tls-trust-anchor-ids, à remplacer quand l'IETF aura fixé le définitif
EXTENSIONS = {
    0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
    13: "signature_algorithms", 16: "alpn",
    18: "signed_certificate_timestamp", 21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret",
    27: "compress_certificate", 28: "record_size_limit", 34: "delegated_credential", 35: "session_ticket",
    41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
    45: "psk_key_exchange_modes", 49: "post_handshake_auth", 50: "signature_algorithms_cert", 51: "key_share",
    0x4469: "application_settings", 0x44CD: "application_settings", 0xCA34: "trust_anchors",
    0xFE0D: "encrypted_client_hello", 0xFF01: "renegotiation_info",
}

MESSAGES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 11: "Certificate", 12: "ServerKeyExchange",
            13: "CertificateRequest", 14: "ServerHelloDone", 16: "ClientKeyExchange", 20: "Finished",
            22: "CertificateStatus"}
ENREGISTREMENTS = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}

# Un ServerHello qui porte ce « random » précis est en fait un HelloRetryRequest (RFC 8446, 4.1.3)
RANDOM_HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def est_grease(code):
    """GREASE (RFC 8701) : valeurs bidon 0x?A?A ajoutées par les navigateurs pour tester les serveurs."""
    return (code & 0x0F0F) == 0x0A0A and (code >> 8) == (code & 0xFF)


def _nomme(code, table, pqc=()):
    return {"code": f"0x{code:04x}", "nom": "GREASE" if est_grease(code) else table.get(code, f"0x{code:04x}"),
            "grease": est_grease(code), "pqc": code in pqc}


class Lecteur:
    """Petit curseur sur des octets. Toute lecture hors limites lève ValueError."""

    def __init__(self, octets):
        self.o, self.i = octets, 0

    def reste(self):
        return len(self.o) - self.i

    def prend(self, n):
        if n > self.reste():
            raise ValueError("message TLS tronqué")
        self.i += n
        return self.o[self.i - n:self.i]

    def entier(self, n):
        return int.from_bytes(self.prend(n), "big")

    def bloc(self, n):
        """Lit une longueur sur n octets, puis le bloc correspondant."""
        return self.prend(self.entier(n))


def _liste16(octets):
    if len(octets) % 2:
        raise ValueError("liste de longueur impaire")
    return [int.from_bytes(octets[i:i + 2], "big") for i in range(0, len(octets), 2)]


def _extensions(lecteur):
    exts = []
    if lecteur.reste():
        bloc = Lecteur(lecteur.bloc(2))
        while bloc.reste():
            code = bloc.entier(2)
            exts.append((code, bloc.bloc(2)))
    return exts


def lit_client_hello(message):
    """message = en-tête Handshake (4 octets) + corps."""
    l = Lecteur(message[4:])
    version = l.entier(2)
    l.prend(32)                                  # random
    session_id = l.bloc(1)
    suites = _liste16(l.bloc(2))
    l.bloc(1)                                    # compression, toujours nulle en TLS 1.3
    exts = _extensions(l)
    r = {"taille": len(message), "version_heritee": VERSIONS.get(version, hex(version)),
         "session_id": len(session_id), "suites": [_nomme(s, SUITES) for s in suites],
         "extensions": [{**_nomme(c, EXTENSIONS), "taille": len(d) + 4} for c, d in exts],
         "sni": None, "alpn": [], "versions": [], "groupes": [], "key_shares": [], "signatures": [],
         "psk": False, "ech": False, "compression_certificat": []}
    alpn_brut, sigs = [], []
    for code, d in exts:
        e = Lecteur(d)
        if code == 0 and d:
            noms = Lecteur(e.bloc(2))
            while noms.reste():
                genre, nom = noms.entier(1), noms.bloc(2)
                if genre == 0:
                    r["sni"] = nom.decode("ascii", "replace")
        elif code == 16:
            protos = Lecteur(e.bloc(2))
            while protos.reste():
                alpn_brut.append(protos.bloc(1))
            r["alpn"] = [p.decode("ascii", "replace") for p in alpn_brut if not (len(p) == 2 and p[0] == p[1] and p[0] & 15 == 10)]
        elif code == 43:
            r["versions"] = [_nomme(v, VERSIONS) for v in _liste16(e.bloc(1))]
        elif code == 10:
            r["groupes"] = [_nomme(g, GROUPES, GROUPES_PQC) for g in _liste16(e.bloc(2))]
        elif code == 51:
            parts = Lecteur(e.bloc(2))
            while parts.reste():
                g = parts.entier(2)
                r["key_shares"].append({**_nomme(g, GROUPES, GROUPES_PQC), "taille": len(parts.bloc(2))})
        elif code == 13:
            sigs = _liste16(e.bloc(2))
            r["signatures"] = [_nomme(s, SIGNATURES, SIGNATURES_PQC) for s in sigs]
        elif code == 27:
            r["compression_certificat"] = [{1: "zlib", 2: "brotli", 3: "zstd"}.get(a, hex(a)) for a in _liste16(e.bloc(1))]
        elif code == 41:
            r["psk"] = True
        elif code == 0xFE0D:
            r["ech"] = True
    r["ja4"] = ja4(version, suites, [c for c, _ in exts], alpn_brut,
                   [int(v["code"], 16) for v in r["versions"]], sigs)
    return r


def lit_server_hello(message):
    l = Lecteur(message[4:])
    version = l.entier(2)
    aleatoire = l.prend(32)
    l.bloc(1)
    suite = l.entier(2)
    l.prend(1)
    exts = _extensions(l)
    r = {"taille": len(message), "hrr": aleatoire == RANDOM_HRR, "version": VERSIONS.get(version, hex(version)),
         "version_heritee": VERSIONS.get(version, hex(version)), "suite": _nomme(suite, SUITES),
         "extensions": [{**_nomme(c, EXTENSIONS), "taille": len(d) + 4} for c, d in exts],
         "key_share": None, "psk": False}
    for code, d in exts:
        e = Lecteur(d)
        if code == 43:
            v = e.entier(2)
            r["version"] = VERSIONS.get(v, hex(v))
        elif code == 51:
            g = e.entier(2)
            # Un HelloRetryRequest ne contient que le groupe demandé, sans clé
            r["key_share"] = {**_nomme(g, GROUPES, GROUPES_PQC), "taille": len(e.bloc(2)) if e.reste() else 0}
        elif code == 41:
            r["psk"] = True
    return r


def ja4(version, suites, exts, alpn, versions, sigs):
    """Empreinte JA4 du client (spécification FoxIO, technical_details/JA4.md)."""
    utiles = [v for v in versions if not est_grease(v)]
    v = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(max(utiles) if utiles else version, "00")
    suites = [s for s in suites if not est_grease(s)]
    exts = [e for e in exts if not est_grease(e)]
    a = "00"
    if alpn and alpn[0]:
        p = alpn[0]
        alnum = all(chr(c).isascii() and chr(c).isalnum() for c in (p[0], p[-1]))
        a = chr(p[0]) + chr(p[-1]) if alnum else p.hex()[0] + p.hex()[-1]

    def h(texte):
        return hashlib.sha256(texte.encode()).hexdigest()[:12] if texte else "0" * 12

    liste_exts = ",".join(sorted(f"{e:04x}" for e in exts if e not in (0, 16)))
    # Sans algorithme de signature, la chaîne s'arrête sans « _ »
    liste_sigs = ",".join(f"{s:04x}" for s in sigs if not est_grease(s))
    return "t{}{}{:02d}{:02d}{}_{}_{}".format(
        v, "d" if 0 in exts else "i", min(len(suites), 99), min(len(exts), 99), a,
        h(",".join(sorted(f"{s:04x}" for s in suites))),
        h(liste_exts + ("_" + liste_sigs if liste_sigs else "")) if liste_exts else "0" * 12)


def lit_flux(octets):
    """Découpe un sens de la connexion en enregistrements TLS, puis en messages.

    Retourne (enregistrements, messages). Chaque enregistrement connaît sa position
    dans le flux TCP, ce qui permet de dire quels paquets l'ont transporté.
    """
    enregs, messages, i, chiffre, tampon, debut = [], [], 0, False, b"", 0
    while i + 5 <= len(octets):
        genre, longueur = octets[i], int.from_bytes(octets[i + 3:i + 5], "big")
        if genre not in ENREGISTREMENTS or longueur > 16384 + 256:
            raise ValueError("ce n'est pas du TLS")
        fin = i + 5 + longueur
        complet = fin <= len(octets)
        # Après ChangeCipherSpec, seul un ClientHello ou un ServerHello peut encore être en clair :
        # c'est le cas en TLS 1.3 après un HelloRetryRequest (RFC 8446, annexe D.4)
        hello = genre == 22 and octets[i + 5:i + 6] in (b"\x01", b"\x02") and \
            4 + int.from_bytes(octets[i + 6:i + 9], "big") == longueur
        clair = genre != 23 and not (chiffre and genre in (21, 22) and not hello)
        e = {"type": ENREGISTREMENTS[genre], "debut": i, "fin": fin, "taille": 5 + longueur,
             "chiffre": not clair, "complet": complet, "messages": []}
        enregs.append(e)
        if not complet:
            break
        if genre == 20:
            chiffre = True                       # à partir d'ici, tout est chiffré (sauf exception ci-dessus)
        elif genre == 21 and clair and longueur >= 2:
            e["alerte"] = octets[i + 6]
        elif genre == 22 and clair:
            if not tampon:
                debut = i
            tampon += octets[i + 5:fin]
            while len(tampon) >= 4 and len(tampon) >= 4 + int.from_bytes(tampon[1:4], "big"):
                n = 4 + int.from_bytes(tampon[1:4], "big")
                nom = MESSAGES.get(tampon[0], f"Handshake {tampon[0]}")
                e["messages"].append(nom)
                messages.append({"nom": nom, "octets": tampon[:n], "taille": n, "debut": debut, "fin": fin})
                tampon = tampon[n:]
        i = fin
    return enregs, messages
