"""python3 -m unittest discover -s tests   (depuis la racine du projet)"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sonde"))
import capture  # noqa: E402
import confnginx  # noqa: E402
import tls  # noqa: E402


class TestJA4(unittest.TestCase):
    def test_exemple_officiel(self):
        # Exemple de FoxIO, technical_details/JA4.md, avec des valeurs GREASE en plus
        suites = [0x0A0A] + [int(x, 16) for x in "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035".split(",")]
        exts = [0x1A1A] + [int(x, 16) for x in "001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015".split(",")]
        sigs = [int(x, 16) for x in "0403,0804,0401,0503,0805,0501,0806,0601".split(",")]
        self.assertEqual(tls.ja4(0x0303, suites, exts, [b"h2", b"http/1.1"], [0x2A2A, 0x0304, 0x0303], sigs),
                         "t13d1516h2_8daaf6152771_e5627efa2ab1")


class TestFlux(unittest.TestCase):
    def flux(self):
        f = capture.Flux()
        f.isn = 2**32 - 3                        # le numéro de séquence repasse par zéro
        return f

    def test_desordre_et_retransmission(self):
        f = self.flux()
        self.assertEqual(f.ajoute(1, b"def"), (3, False))
        self.assertEqual(f.octets, b"")
        self.assertEqual(f.ajoute(2**32 - 2, b"abc"), (0, False))
        self.assertEqual(f.octets, b"abcdef")
        self.assertEqual(f.ajoute(1, b"def"), (3, True))
        self.assertEqual(f.ajoute(2, b"efgh"), (4, False))
        self.assertEqual(f.octets, b"abcdefgh")

    def test_keepalive(self):
        self.assertEqual(self.flux().ajoute(2**32 - 3, b"x"), (None, True))


class TestRobustesse(unittest.TestCase):
    def test_client_hello_tronque(self):
        m = bytes.fromhex("0100002a0303" + "00" * 32 + "00" + "00021301" + "0100" + "0001")
        with self.assertRaises(ValueError):
            tls.lit_client_hello(m)

    def test_pas_du_tls(self):
        with self.assertRaises(ValueError):
            tls.lit_flux(b"GET / HTTP/1.1\r\n\r\n")


class TestExtensions(unittest.TestCase):
    def test_trust_anchors(self):
        exts = bytes.fromhex("ca340003000100")
        corps = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("0000021301" + "0100") + len(exts).to_bytes(2, "big") + exts
        h = tls.lit_client_hello(b"\x01" + len(corps).to_bytes(3, "big") + corps)
        self.assertEqual([(e["code"], e["nom"], e["taille"]) for e in h["extensions"]], [("0xca34", "trust_anchors", 7)])


class TestConfiguration(unittest.TestCase):
    def test_liste_blanche(self):
        chemin = os.path.join(os.path.dirname(__file__), "..", "nginx", "zogzog-pqc")
        noms = {d["nom"]: d["valeur"] for d in confnginx.lire([chemin])}
        self.assertEqual(noms, {"http2": "on", "ssl_ecdh_curve": None, "ssl_early_data": None})


if __name__ == "__main__":
    unittest.main()
