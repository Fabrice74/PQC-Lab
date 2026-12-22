"""Capture passive : observe les paquets du port 443, sans jamais les modifier ni les retarder.

Si la sonde s'arrête, le site continue de fonctionner : nginx ne passe pas par elle.
"""
import collections
import ctypes
import math
import socket
import struct
import threading
import time

import tls

SOL_PACKET, PACKET_VNET_HDR = 263, 15            # linux/if_packet.h
SO_ATTACH_FILTER, SO_TIMESTAMPNS = 26, 35        # asm-generic/socket.h
ENTRANT, SORTANT = 0, 4                          # PACKET_HOST, PACKET_OUTGOING
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16

MAX_CONNEXIONS = 2000                            # au-delà, les plus anciennes sont oubliées
MAX_OCTETS = 65536                               # par sens et par connexion
DUREE_VIE = 600                                  # secondes
SANS_HELLO = 30                                  # oubli des connexions qui n'envoient pas de ClientHello


def filtre_bpf(port):
    """Filtre « tcp port N » exécuté par le noyau : le reste n'atteint pas la sonde.
    Obtenu avec : tcpdump -y EN10MB -dd 'tcp port 443'"""
    code = [(0x28, 0, 0, 12), (0x15, 0, 6, 0x86DD), (0x30, 0, 0, 20), (0x15, 0, 15, 6), (0x28, 0, 0, 54),
            (0x15, 12, 0, port), (0x28, 0, 0, 56), (0x15, 10, 11, port), (0x15, 0, 10, 0x800), (0x30, 0, 0, 23),
            (0x15, 0, 8, 6), (0x28, 0, 0, 20), (0x45, 6, 0, 0x1FFF), (0xB1, 0, 0, 14), (0x48, 0, 0, 14),
            (0x15, 2, 0, port), (0x48, 0, 0, 16), (0x15, 0, 1, port), (6, 0, 0, 0x40000), (6, 0, 0, 0)]
    return b"".join(struct.pack("HBBI", *i) for i in code)


def interface_par_defaut():
    with open("/proc/net/route", encoding="ascii") as f:
        for ligne in f.readlines()[1:]:
            c = ligne.split()
            if c[1] == "00000000":
                return c[0]
    raise SystemExit("aucune route par défaut : précise SONDE_INTERFACE")


class Flux:
    """Un sens de la connexion TCP, remis dans l'ordre grâce aux numéros de séquence."""

    def __init__(self):
        self.isn, self.octets, self.attente = None, b"", {}

    def ajoute(self, seq, charge):
        """Retourne (position dans le flux, vrai si ces octets avaient déjà été vus)."""
        pos = (seq - self.isn - 1) % 2**32
        if pos > 2**31:
            return None, True                    # avant le début du flux (keepalive TCP)
        deja = pos + len(charge) <= len(self.octets) or pos in self.attente
        if pos + len(charge) <= MAX_OCTETS:
            self.attente[pos] = max(self.attente.get(pos, b""), charge, key=len)
        while True:
            pret = [p for p in self.attente if p <= len(self.octets)]
            if not pret:
                return pos, deja
            for p in pret:
                self.octets += self.attente.pop(p)[len(self.octets) - p:]


class Connexion:
    def __init__(self, t):
        self.t0, self.paquets, self.trames = t, [], []
        self.flux = {"client": Flux(), "serveur": Flux()}
        self.mss = {}
        self.finie = self.cible = False
        self.erreur = None

    def ajoute(self, t, sens, p, trame, gso):
        flux = self.flux[sens]
        if p["flags"] & SYN:
            flux.isn = p["seq"]
            self.mss[sens] = p["mss"]
        if flux.isn is None:
            return
        n = len(p["charge"])
        pos, deja = flux.ajoute(p["seq"], p["charge"]) if n else (None, False)
        # Le noyau regroupe souvent plusieurs paquets en un seul (GRO/TSO) pour aller plus vite.
        # gso = taille de charge utile de chaque paquet réel, donnée par l'en-tête virtio_net.
        segments = math.ceil(n / gso) if gso and n > gso else 1
        self.trames.append((t, trame))
        self.paquets.append({"t": t - self.t0, "sens": sens, "flags": p["flags"], "charge": n, "segments": segments,
                             "utile": gso if segments > 1 else n,   # charge utile d'un paquet réel
                             "octets_ip": n + segments * p["entetes"], "pos": pos, "retransmis": bool(n and deja)})


def lit_trame(trame):
    """Ethernet -> IPv4 ou IPv6 -> TCP. Retourne None si ce n'est pas le cas."""
    genre = int.from_bytes(trame[12:14], "big")
    if genre == 0x0800:
        ihl, total = (trame[14] & 15) * 4, int.from_bytes(trame[16:18], "big")
        src, dst = socket.inet_ntop(socket.AF_INET, trame[26:30]), socket.inet_ntop(socket.AF_INET, trame[30:34])
        debut = 14 + ihl
        # Longueur 0 : paquet regroupé de plus de 64 Ko, sa taille réelle est celle de la trame
        fin = 14 + total if total else len(trame)
    elif genre == 0x86DD:
        src, dst = socket.inet_ntop(socket.AF_INET6, trame[22:38]), socket.inet_ntop(socket.AF_INET6, trame[38:54])
        debut, fin = 54, 54 + int.from_bytes(trame[18:20], "big")
    else:
        return None
    sport, dport, seq, _, decalage, flags = struct.unpack("!HHIIBB", trame[debut:debut + 14])
    fin_tcp = debut + (decalage >> 4) * 4
    mss, i = None, debut + 20
    while flags & SYN and i + 1 < fin_tcp and trame[i]:
        if trame[i] == 1:
            i += 1
            continue
        if trame[i] == 2:
            mss = int.from_bytes(trame[i + 2:i + 4], "big")
        i += max(trame[i + 1], 2)
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "seq": seq, "flags": flags, "mss": mss,
            "charge": trame[fin_tcp:fin], "entetes": fin_tcp - 14}


class Capture(threading.Thread):
    def __init__(self, interface, port, nom):
        super().__init__(daemon=True)
        self.port, self.nom = port, nom
        self.connexions = collections.OrderedDict()
        self.verrou = threading.Condition()
        s = self.prise = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        filtre = filtre_bpf(port)
        tampon = ctypes.create_string_buffer(filtre)
        s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", len(filtre) // 8, ctypes.addressof(tampon)))
        s.setsockopt(SOL_PACKET, PACKET_VNET_HDR, 1)
        s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind((interface, 3))                   # 3 = ETH_P_ALL : paquets entrants ET sortants

    def run(self):
        menage = time.time()
        while True:
            donnees, annexes, _, adresse = self.prise.recvmsg(262144, 128)
            t = time.time()
            for niveau, genre, valeur in annexes:
                if niveau == socket.SOL_SOCKET and genre == SO_TIMESTAMPNS:
                    s, ns = struct.unpack("qq", valeur[:16])
                    t = s + ns / 1e9             # horodatage posé par le noyau, pas par Python
            gso_type, _, gso = struct.unpack("=xBHH", donnees[:6])
            with self.verrou:
                try:
                    self.recoit(t, adresse[2], donnees[10:], gso if gso_type else 0)
                except (ValueError, IndexError, struct.error):
                    pass                         # paquet mal formé : ignoré
                if t - menage > 5:
                    menage = t
                    self.menage(t)

    def recoit(self, t, direction, trame, gso):
        p = lit_trame(trame)
        if p is None:
            return
        if direction == ENTRANT and p["dport"] == self.port:
            cle, sens = (p["src"], p["sport"]), "client"
        elif direction == SORTANT and p["sport"] == self.port:
            cle, sens = (p["dst"], p["dport"]), "serveur"
        else:
            return
        c = self.connexions.get(cle)
        if sens == "client" and p["flags"] & (SYN | ACK) == SYN and (c is None or c.finie or c.flux["client"].isn != p["seq"]):
            if len(self.connexions) >= MAX_CONNEXIONS:
                self.connexions.popitem(last=False)
            c = self.connexions[cle] = Connexion(t)
        if c is None or c.finie:
            return
        c.ajoute(t, sens, p, trame, gso)
        if p["charge"]:
            self.analyse(cle, c)
        if p["flags"] & (FIN | RST):
            c.finie = True
        if c.finie:
            self.verrou.notify_all()

    def analyse(self, cle, c):
        try:
            enregs, messages = tls.lit_flux(c.flux["client"].octets)
            if messages and not c.cible:
                # Vie privée : les visites des autres sites du serveur sont oubliées dès qu'on lit leur nom
                if (tls.lit_client_hello(messages[0]["octets"])["sni"] or "").lower() != self.nom:
                    del self.connexions[cle]
                    return
                c.cible = True
        except ValueError:
            del self.connexions[cle]
            return
        # Premier enregistrement chiffré du client. En TLS 1.3 c'est son Finished, en TLS 1.2 sa
        # première requête : dans les deux cas la poignée de main est finie, on arrête d'écouter.
        c.finie = any(e["type"] == "ApplicationData" and e["complet"] for e in enregs) or \
            len(c.flux["client"].octets) >= MAX_OCTETS

    def menage(self, t):
        for cle, c in list(self.connexions.items()):
            if t - c.t0 > (DUREE_VIE if c.cible else SANS_HELLO):
                del self.connexions[cle]

    def cherche(self, ip, port, delai=1.0):
        """Attend au plus une seconde que la connexion du visiteur soit complètement analysée."""
        with self.verrou:
            self.verrou.wait_for(lambda: (c := self.connexions.get((ip, port))) and c.cible and c.finie, delai)
            c = self.connexions.get((ip, port))
            return c if c and c.cible and c.finie else None
