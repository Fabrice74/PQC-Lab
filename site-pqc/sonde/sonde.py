#!/usr/bin/env python3
"""Sonde TLS : explique à chaque visiteur la poignée de main de SA propre connexion.

  navigateur --- 443 ---> nginx --- /api/session ---> cette sonde (127.0.0.1:8081)
                   \\__ copie passive des paquets ______/

nginx transmet l'IP et le port source du visiteur ; la sonde retrouve la connexion capturée
qui porte ce couple. Python standard uniquement, aucune dépendance à installer.
"""
import base64
import http.server
import json
import os
import struct

import capture
import certificat
import confnginx
import tls

NOM = os.environ.get("SONDE_NOM", "pqc.zogzog.xyz").lower()
PORT_TLS = int(os.environ.get("SONDE_PORT_TLS", "443"))
PORT_HTTP = int(os.environ.get("SONDE_PORT_HTTP", "8081"))
FICHIERS_NGINX = os.environ.get("SONDE_CONF_NGINX", "").split()


def pcap(trames):
    """Écrit les trames au format pcap, lisible par Wireshark."""
    r = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)
    for t, trame in trames:
        r += struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(trame), len(trame)) + trame
    return base64.b64encode(r).decode()


def etiquettes(paquet, enregs):
    """Quels messages TLS ce paquet transporte-t-il, en tout ou en partie ?"""
    if paquet["pos"] is None:
        return []
    a, b = paquet["pos"], paquet["pos"] + paquet["charge"]
    return [{"nom": " + ".join(e["messages"]) or e["type"], "chiffre": e["chiffre"], "pqc": e.get("pqc", False), "taille": e["taille"],
             "debut": e["debut"] >= a, "fin": e["fin"] <= b} for e in enregs if e["debut"] < b and e["fin"] > a]


def nomme_chiffres(enregs, version, reprise, certificats):
    """Donne un nom aux enregistrements chiffrés du serveur, quand leur taille le prouve.

    En TLS 1.3 leur contenu est illisible, mais l'ordre des messages est fixé par la RFC 8446 et
    OpenSSL en met un par enregistrement. Surcoût de chacun : 5 (en-tête) + 1 (type) + 16 (tag AEAD).
    On vérifie que la taille du 2e correspond exactement aux certificats publics du site.
    """
    chiffres = [e for e in enregs if e["type"] == "ApplicationData"]
    if version != "TLS 1.3":
        return
    if reprise and len(chiffres) == 2:
        noms = ["EncryptedExtensions", "Finished"]
    elif len(chiffres) == 4 and certificats and \
            chiffres[1]["taille"] == 22 + 4 + 1 + 3 + sum(c["taille"] + 5 for c in certificats):
        noms = ["EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"]
    else:
        return
    for e, nom in zip(chiffres, noms):
        e["messages"] = [nom]


def decrit(c, certificats):
    """Transforme une connexion capturée en faits prêts à afficher."""
    enr_c, msg_c = tls.lit_flux(c.flux["client"].octets)
    enr_s, msg_s = tls.lit_flux(c.flux["serveur"].octets)
    hellos_c = [m for m in msg_c if m["nom"] == "ClientHello"]
    hellos_s = [(m, tls.lit_server_hello(m["octets"])) for m in msg_s if m["nom"] == "ServerHello"]
    r = {"hrr": any(h["hrr"] for _, h in hellos_s), "mss": c.mss, "client_hello": None, "server_hello": None}

    def transport(m, sens):
        """Paquets utiles (hors retransmissions) qui portent le message m."""
        ps = [p for p in c.paquets if p["sens"] == sens and p["pos"] is not None and not p["retransmis"]
              and p["pos"] < m["fin"] and p["pos"] + p["charge"] > m["debut"]]
        n = 0
        for p in ps:
            premier = max(m["debut"] - p["pos"], 0) // p["utile"]
            dernier = (min(m["fin"], p["pos"] + p["charge"]) - p["pos"] - 1) // p["utile"]
            n += dernier - premier + 1
        return {"paquets": n, "t_debut": ps[0]["t"], "t_fin": ps[-1]["t"]} if ps else None

    # Repère les messages qui transportent une clé post-quantique, et nomme les HelloRetryRequest
    for m in hellos_c:
        for e in (e for e in enr_c if m["debut"] <= e["debut"] < m["fin"]):
            e["pqc"] = any(k["pqc"] for k in tls.lit_client_hello(m["octets"])["key_shares"])
    for m, h in hellos_s:
        for e in (e for e in enr_s if m["debut"] <= e["debut"] < m["fin"]):
            if h["hrr"]:
                e["messages"] = ["HelloRetryRequest"]
            else:
                e["pqc"] = bool(h["key_share"] and h["key_share"]["pqc"])

    for m in hellos_c[-1:]:
        r["client_hello"] = {**tls.lit_client_hello(m["octets"]), "hex": m["octets"].hex(),
                             "transport": transport(m, "client")}
    if r["hrr"]:
        r["premier_client_hello"] = tls.lit_client_hello(hellos_c[0]["octets"])
    for m, h in hellos_s[-1:]:
        r["server_hello"] = {**h, "hex": m["octets"].hex(), "transport": transport(m, "serveur")}
        nomme_chiffres(enr_s, h["version"], h["psk"], certificats)
        # En TLS 1.3, le premier enregistrement chiffré du client est son Finished
        for e in [e for e in enr_c if h["version"] == "TLS 1.3" and e["type"] == "ApplicationData"][:1]:
            e["messages"] = ["Finished"]
    chiffres = [e for e in enr_s if e["chiffre"]]
    r["serveur_chiffre"] = {"enregistrements": [{"nom": " + ".join(e["messages"]) or None, "taille": e["taille"]} for e in chiffres], "octets": sum(e["taille"] for e in chiffres)}
    r["messages_serveur"] = [{"nom": m["nom"], "taille": m["taille"]} for m in msg_s]
    r["alerte"] = next((e["alerte"] for e in enr_s + enr_c if "alerte" in e), None)

    r["paquets"] = [{"t_ms": round(p["t"] * 1000, 3), "sens": p["sens"], "charge": p["charge"],
                     "segments": p["segments"], "octets_ip": p["octets_ip"], "retransmis": p["retransmis"],
                     "flags": [n for n, b in (("SYN", 2), ("ACK", 16), ("PSH", 8), ("FIN", 1), ("RST", 4)) if p["flags"] & b],
                     "contenu": etiquettes(p, enr_c if p["sens"] == "client" else enr_s)} for p in c.paquets]
    for sens in ("client", "serveur"):
        ps = [p for p in c.paquets if p["sens"] == sens]
        r["total_" + sens] = {"paquets": sum(p["segments"] for p in ps), "octets_ip": sum(p["octets_ip"] for p in ps)}

    # RTT vu du serveur : entre son SYN-ACK et l'ACK du client
    syn_ack = next((p["t"] for p in c.paquets if p["sens"] == "serveur" and p["flags"] & 2), None)
    ack = next((p["t"] for p in c.paquets if p["sens"] == "client" and not p["flags"] & 2), None)
    r["rtt_ms"] = round((ack - syn_ack) * 1000, 3) if syn_ack is not None and ack is not None else None
    r["duree_ms"] = round(c.paquets[-1]["t"] * 1000, 3)
    r["pcap"] = pcap(c.trames)
    return r


class Requete(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "sonde", ""

    def do_GET(self):
        if self.path == "/sante":
            return self.repond(200, {"ok": etat.is_alive()})
        if self.path != "/api/session":
            return self.repond(404, {"erreur": "inconnu"})
        e = self.headers
        ip, port = e.get("X-Visiteur-IP", ""), e.get("X-Visiteur-Port", "")
        r = {"nom": NOM, "capture": None, "certificats": cert.lire(), "configuration": confnginx.lire(FICHIERS_NGINX),
             # Le verdict vient de nginx lui-même : c'est lui qui a négocié la session
             "nginx": {k: e.get("X-TLS-" + k) or None for k in ("Protocole", "Suite", "Groupe", "ALPN", "Reprise", "SNI")}}
        c = etat.cherche(ip, int(port)) if port.isdigit() else None
        if c:
            try:
                r["capture"] = decrit(c, r["certificats"])
            except (ValueError, IndexError) as err:
                print("analyse impossible :", err, flush=True)
        self.repond(200, r)

    def repond(self, code, objet):
        corps = json.dumps(objet, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def log_message(self, *_):
        pass                                     # pas de journal des visiteurs


if __name__ == "__main__":
    interface = os.environ.get("SONDE_INTERFACE") or capture.interface_par_defaut()
    etat = capture.Capture(interface, PORT_TLS, NOM)
    etat.start()
    cert = certificat.Certificat(NOM, PORT_TLS)
    print(f"sonde prête : {NOM}, capture sur {interface}, API sur 127.0.0.1:{PORT_HTTP}", flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT_HTTP), Requete).serve_forever()
