"use strict";
{
const $ = id => document.getElementById(id);
// Tout ce qui vient du réseau (SNI, ALPN, certificat…) est du texte, jamais du HTML
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
// Langue : les deux textes sont écrits côte à côte, L() choisit. Français par défaut,
// sinon ?lang=en dans l'adresse, sinon le dernier choix fait avec le bouton.
const LANGUES = ["fr", "en"];
const memoire = {
  lit() { try { return localStorage.getItem("langue"); } catch { return null; } },   // stockage parfois bloqué
  garde(v) { try { localStorage.setItem("langue", v); } catch { /* le choix ne sera pas retenu */ } },
};
let langue = [new URLSearchParams(location.search).get("lang"), memoire.lit()].find(l => LANGUES.includes(l)) ?? "fr";
const L = (fr, en) => langue === "en" ? en : fr;
const region = () => L("fr-FR", "en-GB");
const nb = n => Number(n).toLocaleString(region());
const ms = n => Number(n).toLocaleString(region(), {maximumFractionDigits: n < 10 ? 2 : 1});
const pl = (n, mot) => `${nb(n)} ${mot}${n > 1 ? "s" : ""}`;
const paquets = n => pl(n, L("paquet", "packet"));
const octets = n => `${nb(n)} ${L("octets", "bytes")}`;
const pc = n => `${Math.round(n * 100)}${L(" %", "%")}`;
const deuxPoints = () => L(" :", ":");
const date = s => L(s.split("-").reverse().join("."), new Date(s).toLocaleDateString("en-GB", {day: "numeric", month: "short", year: "numeric", timeZone: "UTC"}));
const code = v => `<code>${esc(v)}</code>`;

// Tailles fixées par les normes : [clé publique ML-KEM du client, chiffré ML-KEM du serveur, part classique]
const HYBRIDES = {
  X25519MLKEM768: [1184, 1088, 32, "X25519", "ML-KEM-768"],
  SecP256r1MLKEM768: [1184, 1088, 65, "P-256", "ML-KEM-768"],
  SecP384r1MLKEM1024: [1568, 1568, 97, "P-384", "ML-KEM-1024"],
};
const TUPLES = [["X25519MLKEM768"], ["X25519", "secp256r1"], ["X448", "secp384r1", "secp521r1"], ["ffdhe2048", "ffdhe3072"]];
const DIRECTIVES = {
  http2: ["Autorise HTTP/2, négocié par ALPN pendant la poignée de main.", "Allows HTTP/2, negotiated with ALPN during the handshake."],
  ssl_protocols: ["Versions acceptées. Le post-quantique n'existe qu'en TLS 1.3.", "Accepted versions. Post-quantum key exchange only exists in TLS 1.3."],
  ssl_ciphers: ["Suites acceptées en TLS 1.2 seulement. En TLS 1.3, OpenSSL utilise ses trois suites par défaut.", "Accepted cipher suites, for TLS 1.2 only. In TLS 1.3, OpenSSL uses its three default suites."],
  ssl_prefer_server_ciphers: ["off : pour la suite, le serveur suit l'ordre de préférence du client.", "off: for the cipher suite, the server follows the client's order of preference."],
  ssl_ecdh_curve: ["Groupes d'échange de clés. C'est ici que se joue le post-quantique.", "Key exchange groups. This is where post-quantum is decided."],
  ssl_conf_command: ["Réglage transmis directement à OpenSSL.", "Setting passed directly to OpenSSL."],
  ssl_session_cache: ["Mémorise les sessions pour les reprendre sans refaire toute l'authentification.", "Remembers sessions so they can be resumed without repeating the full authentication."],
  ssl_session_timeout: ["Durée pendant laquelle une session peut être reprise.", "How long a session can be resumed."],
  ssl_session_tickets: ["off : la session reste dans la mémoire du serveur, au lieu d'être confiée au client dans un ticket chiffré.", "off: the session stays in the server's memory instead of being handed to the client in an encrypted ticket."],
  ssl_early_data: ["0-RTT, désactivé par défaut car il expose au rejeu.", "0-RTT, disabled by default because it is exposed to replay."],
};

const puces = (liste, classe = () => "", suffixe = () => "") => `<ul class="puces">${liste.map(x =>
  `<li class="${x.grease ? "grease" : ""} ${x.pqc ? "pqc" : ""} ${classe(x)}">${esc(x.nom)}${suffixe(x)}</li>`).join("")}</ul>`;

function echelle(c, exemple) {
  const lignes = c.paquets.map(p => {
    const noms = p.contenu.map(e => {
      const nom = e.chiffre && !["EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"].includes(e.nom) ? L("données chiffrées", "encrypted data") : e.nom;
      return {nom: nom + (e.debut && e.fin ? "" : e.debut ? L(" (début)", " (start)") : e.fin ? L(" (fin)", " (end)") : L(" (suite)", " (continued)")), hello: /Hello$|Retry/.test(e.nom), chiffre: e.chiffre};
    });
    const uniques = noms.filter((n, i) => noms.findIndex(m => m.nom === n.nom) === i);
    const clair = uniques.filter(n => !n.chiffre).map(n => n.hello ? `<b>${esc(n.nom)}</b>` : esc(n.nom)).join(", ");
    const secret = uniques.filter(n => n.chiffre).map(n => esc(n.nom)).join(", ");
    const texte = clair + (clair && secret ? "<br>" : "") + (secret ? `${L("chiffré :", "encrypted:")} ${secret}` : "") || esc(p.flags.join(", "));
    const q = p.contenu.some(e => e.pqc);
    return `<div class="pas ${p.sens} ${q ? "q" : ""} ${p.charge ? "" : "ack"}"><time>${ms(p.t_ms)} ms</time><div>
      <p>${texte} <small class="fixe">${p.charge ? `${octets(p.charge)}, ${paquets(p.segments)}` : ""}${p.retransmis ? L(", retransmis", ", retransmitted") : ""}</small></p>
      <div class="fleche" style="--h:${Math.min(2 + p.charge / 220, 14).toFixed(1)}px"><i></i></div></div></div>`;
  }).join("");
  return `<div class="poles"><span>${exemple ? "Client" : L("Votre navigateur", "Your browser")}</span><span>nginx</span></div>${lignes}`;
}

// Extensions dont le nom seul ne suffit pas
const PRECISIONS = {"0xca34": ["brouillon IETF", "IETF draft"], "0x4469": ["ancien code", "old code"]};
const nomExtension = e => e.nom + (PRECISIONS[e.code] ? ` (${L(...PRECISIONS[e.code])})` : "");

// Barre empilée : où partent les octets d'un Hello
function composition(h, keyShare) {
  const exts = [...h.extensions].sort((a, b) => b.taille - a.taille);
  const parts = [], reste = [];
  for (const e of exts) (e.nom === "key_share" || (parts.length < 4 && e.taille > h.taille * .04) ? parts : reste).push(e);
  parts.sort((a, b) => (b.nom === "key_share") - (a.nom === "key_share"));
  const autres = h.taille - parts.reduce((s, e) => s + e.taille, 0);
  const li = [...parts.map(e => [nomExtension(e), e.taille, e.nom === "key_share" && keyShare ? "q" : ""]), [L("en-tête, suites et autres extensions", "header, cipher suites and other extensions"), autres, "r"]];
  return `<div class="barre" role="img" aria-label="${L("Répartition des octets", "Breakdown of the bytes")}">${li.map(([, t, k]) =>
    `<i class="${k === "q" ? "pqc" : k === "r" ? "reste" : ""}" style="width:${t / h.taille * 100}%"></i>`).join("")}</div>
    <ul class="part">${li.map(([n, t, k]) => `<li class="${k}">${esc(n)}${deuxPoints()} ${octets(t)} (${pc(t / h.taille)})</li>`).join("")}</ul>`;
}

function hexa(hex, taillePart) {
  // La clé la plus grosse est aussi la plus longue suite d'octets « aléatoires » : on la repère par son code de groupe et sa taille
  const motif = taillePart && taillePart.code.slice(2) + taillePart.taille.toString(16).padStart(4, "0");
  let i = motif ? hex.indexOf(motif) : -1;
  while (i > 0 && i % 2) i = hex.indexOf(motif, i + 1);
  const [a, b] = i < 0 ? [-1, -1] : [i / 2 + 4, i / 2 + 4 + taillePart.taille];
  let r = "";
  for (let l = 0; l < hex.length / 2; l += 16) {
    r += l.toString(16).padStart(4, "0") + "  ";
    let ouvert = false;
    for (let o = l; o < Math.min(l + 16, hex.length / 2); o++) {
      const dedans = o >= a && o < b;
      if (dedans && !ouvert) r += "<mark>";
      if (!dedans && ouvert) r += "</mark>";
      ouvert = dedans;
      r += hex.substr(o * 2, 2) + (o % 16 < 15 && o + 1 < hex.length / 2 ? " " : "");
    }
    r += (ouvert ? "</mark>" : "") + "\n";
  }
  return `<pre>${r}</pre>`;
}

const nombrePaquets = t => `<div><strong>${t ? nb(t.paquets) : "?"}</strong><span>${t?.paquets > 1 ? L("paquets TCP nécessaires", "TCP packets needed") : L("paquet TCP suffit", "TCP packet is enough")}</span></div>`;

function sectionClient(c, groupe, exemple) {
  const h = c.client_hello, t = h.transport, q = h.key_shares.some(k => k.pqc);
  const grosse = [...h.key_shares].sort((a, b) => b.taille - a.taille)[0];
  const sigPqc = h.signatures.some(s => s.pqc);
  const part = c.premier_client_hello;
  return `<section class="band"><h2>${exemple ? L("Le client propose", "The client makes an offer") : L("Votre navigateur propose", "Your browser makes an offer")}</h2>
  <p class="intro">${L("Le ClientHello ouvre la négociation. Il circule en clair : tout équipement placé sur le chemin peut le lire.", "The ClientHello opens the negotiation. It travels in clear text: any device on the path can read it.")}</p>
  <div class="chiffres"><div><strong>${nb(h.taille)}</strong><span>${L("octets de ClientHello", "bytes of ClientHello")}</span></div>
  ${nombrePaquets(t)}
  <div><strong>${nb(h.key_shares.reduce((s, k) => s + k.taille, 0))}</strong><span>${L("octets de clés publiques", "bytes of public keys")}</span></div></div>
  ${composition(h, q)}
  ${t?.paquets > 1 ? `<p>${L(`Ce ClientHello ne tient pas dans un seul paquet (MSS annoncé : ${nb(c.mss.serveur)} octets par le serveur, options TCP comprises). Certains équipements qui attendaient un ClientHello en un seul paquet le bloquent ou le laissent passer sans l'analyser : c'est un point à tester sur les pare-feux et proxys. Voir`,
    `This ClientHello does not fit in a single packet (MSS announced by the server: ${nb(c.mss.serveur)} bytes, TCP options included). Some devices that expected a ClientHello in one packet block it, or let it through without inspecting it: this is worth testing on firewalls and proxies. See`)} <a href="https://tldr.fail/">tldr.fail</a>.</p>` : ""}
  ${part ? `<p>${L(`C'est le <b>deuxième</b> ClientHello. Le premier (${nb(part.taille)} octets) ne contenait qu'une clé ${part.key_shares.map(k => code(k.nom)).join(", ")}, et le serveur a demandé autre chose.`,
    `This is the <b>second</b> ClientHello. The first one (${nb(part.taille)} bytes) only contained a ${part.key_shares.map(k => code(k.nom)).join(", ")} key, and the server asked for something else.`)}</p>` : ""}
  <div class="deux">
  <div class="pile"><div><h3>${L("Groupes d'échange de clés", "Key exchange groups")}</h3>${puces(h.groupes, g => g.nom === groupe ? "choisi" : "", g => {
    const k = h.key_shares.find(k => k.code === g.code); return k && !g.grease ? `* <small>${L(`+ clé de ${nb(k.taille)} octets`, `+ ${nb(k.taille)}-byte key`)}</small>` : ""; })}
  <p>${L("Dans l'ordre de préférence du navigateur. Pour gagner un aller-retour, il envoie déjà une clé publique pour les groupes qu'il juge probables (spécifié avec un *). En jaune : post-quantique. Encadré : le groupe retenu.",
    "In the browser's order of preference. To save a round trip, it already sends a public key for the groups it considers likely (marked with a *). Yellow: post-quantum. Outlined: the selected group.")}</p></div>
  <div><h3>${L("Signatures acceptées", "Accepted signatures")}</h3>${puces(h.signatures)}
  <p>${sigPqc ? L("Ce client annonce savoir vérifier ML-DSA, une signature post-quantique (en jaune). Pour l'utiliser, il faudrait en plus que ce site possède un certificat ML-DSA émis par une autorité que le client reconnaît.",
      "This client says it can verify ML-DSA, a post-quantum signature (in yellow). To use it, this site would also need an ML-DSA certificate issued by an authority the client trusts.")
    : L("Aucune signature post-quantique (ML-DSA) : ce client refuserait un certificat post-quantique. L'authentification reste donc classique pour l'instant.",
      "No post-quantum signature (ML-DSA): this client would reject a post-quantum certificate. Authentication therefore remains classical for now.")}</p></div>
  <div><h3>${L("Le reste de la demande", "The rest of the request")}</h3>
  <p>${L("Site demandé (SNI) :", "Requested site (SNI):")} ${code(h.sni)}${L(", lisible par tous", ", readable by anyone")}${h.ech ? L(". L'extension ECH, qui sert à le masquer, est présente ici, mais ce serveur ne la gère pas", ". The ECH extension, designed to hide it, is present here, but this server does not support it") : ""}.<br>
  ${L("Protocoles applicatifs (ALPN) :", "Application protocols (ALPN):")} ${h.alpn.length ? h.alpn.map(code).join(", ") : L("aucun", "none")}.<br>
  ${h.compression_certificat.length ? `${L("Compression de certificat acceptée :", "Accepted certificate compression:")} ${h.compression_certificat.map(code).join(", ")}.<br>` : ""}
  ${L("Empreinte JA4 :", "JA4 fingerprint:")} ${code(h.ja4)}</p>
  <p class="note">${L("JA4 résume le ClientHello. Des pare-feux et des services anti-robots s'en servent pour reconnaître un type de client, sans rien déchiffrer.", "JA4 summarises the ClientHello. Firewalls and anti-bot services use it to recognise a type of client without decrypting anything.")}${h.suites.some(s => s.grease) ? L(" Les valeurs GREASE sont des leurres ajoutés par le navigateur pour vérifier que les serveurs ignorent bien ce qu'ils ne connaissent pas (RFC 8701).", " GREASE values are decoys added by the browser to check that servers really ignore what they do not know (RFC 8701).") : ""}</p></div></div>
  <div class="pile"><div><h3>${L("Versions et suites", "Versions and cipher suites")}</h3>${puces(h.versions.length ? h.versions : [{nom: h.version_heritee}])}${puces(h.suites, s => s.code === c.server_hello?.suite.code ? "choisi" : "")}
  <p>${L("En TLS 1.3, une suite (<code>TLS_AES…</code>) ne dit rien de l'échange de clés ni du certificat. Celles qui contiennent <code>_WITH_</code> servent à TLS 1.2.", "In TLS 1.3, a cipher suite (<code>TLS_AES…</code>) says nothing about the key exchange or the certificate. Those containing <code>_WITH_</code> are for TLS 1.2.")}</p></div>
  ${h.extensions.some(e => e.code === "0xca34") ? `<div><h3>${L("Extension trust_anchors", "The trust_anchors extension")}</h3><p>${L("Avec cette extension, le client indique au serveur des autorités de certification qu'il accepte, sous forme d'identifiants courts. Un serveur qui possède plusieurs certificats peut ainsi envoyer celui que ce client saura vérifier. C'est encore un", "With this extension, the client tells the server which certificate authorities it accepts, using short identifiers. A server that holds several certificates can then send the one this client is able to verify. It is still an")} <a href="https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/">${L("brouillon de l'IETF", "IETF draft")}</a>${L(", et ce serveur l'ignore.", ", and this server ignores it.")}</p></div>` : ""}</div>
  </div>
  <details><summary>${L("Voir le ClientHello octet par octet", "View the ClientHello byte by byte")}</summary>${hexa(h.hex, grosse)}<p class="note">${L(`Surligné : la clé publique ${esc(grosse?.nom ?? "")}.`, `Highlighted: the ${esc(grosse?.nom ?? "")} public key.`)}</p></details></section>`;
}

function decisions(d) {
  const c = d.capture, h = c.client_hello, s = c.server_hello, conf = Object.fromEntries(d.configuration.map(x => [x.nom, x.valeur]));
  const versions = (h.versions.length ? h.versions : [{nom: h.version_heritee}]).filter(v => !v.grease).map(v => v.nom);
  const groupes = h.groupes.map(g => g.nom), tls13 = s.version === "TLS 1.3", r = [];
  r.push(["Version", L(`Le client propose ${versions.map(code).join(", ")}. Le serveur accepte ${code(conf.ssl_protocols ?? "TLSv1.2 TLSv1.3")}.`, `The client offers ${versions.map(code).join(", ")}. The server accepts ${code(conf.ssl_protocols ?? "TLSv1.2 TLSv1.3")}.`),
    L(`La plus haute version commune : ${s.version}.`, `The highest common version: ${s.version}.`)]);
  const groupe = L("Groupe", "Group");
  if (d.nginx.Groupe && !conf.ssl_ecdh_curve && tls13) {
    const i = TUPLES.findIndex(t => t.some(g => groupes.includes(g)));
    const rangs = TUPLES.slice(0, 2).map(t => t.map(code).join(L(" ou ", " or "))).join(L(", puis ", ", then "));
    r.push([groupe, L(`Aucune liste n'est imposée dans nginx, donc OpenSSL 3.5 applique la sienne, par rangs : ${rangs}, puis d'autres. ${i === 0 ? "Le client connaît le premier rang." : "Le client ne connaît pas le premier rang."}`,
        `nginx does not impose a list, so OpenSSL 3.5 applies its own, tier by tier: ${rangs}, then others. ${i === 0 ? "The client supports the first tier." : "The client does not support the first tier."}`),
      `${d.nginx.Groupe}${c.hrr ? L(", quitte à demander une nouvelle clé au client (HelloRetryRequest)", ", even if it means asking the client for a new key (HelloRetryRequest)") : L(", dont la clé était déjà dans le ClientHello", ", whose key was already in the ClientHello")}.`]);
  } else if (d.nginx.Groupe) {
    r.push([groupe, tls13 ? `${L("Liste imposée dans nginx :", "List imposed in nginx:")} ${code(conf.ssl_ecdh_curve)}.` : L("En TLS 1.2, les groupes post-quantiques ne sont pas utilisables, même si les deux côtés les connaissent.", "In TLS 1.2, post-quantum groups cannot be used, even if both sides support them."), `${d.nginx.Groupe}.`]);
  }
  r.push([L("Suite", "Cipher suite"), conf.ssl_prefer_server_ciphers === "on" ? L("Le serveur impose son ordre de préférence.", "The server imposes its own order of preference.") : `${L("Le serveur suit l'ordre du client", "The server follows the client's order")} (${code("ssl_prefer_server_ciphers off")}).`, `${s.suite.nom}.`]);
  const cert = d.certificats?.[0];
  if (cert) r.push([L("Certificat", "Certificate"), s.psk ? L("Session reprise : client et serveur partagent déjà un secret issu d'une visite précédente.", "Resumed session: client and server already share a secret from a previous visit.")
      : L(`Le serveur possède une clé ${esc(cert.cle)}. Il doit signer avec un algorithme que le client accepte.`, `The server holds an ${esc(cert.cle)} key. It must sign with an algorithm the client accepts.`),
    s.psk ? L("Aucun certificat renvoyé.", "No certificate sent.") : tls13 && cert.signature_tls ? L(`Signature ${cert.signature_tls}, imposée par le type de clé.`, `${cert.signature_tls} signature, dictated by the key type.`) : L("Signature avec la clé du certificat.", "Signature made with the certificate key.")]);
  return `<div class="regles">${r.map(([a, b, f]) => `<div><h3>${a}</h3><p>${b}</p><p class="fin">${esc(f)}</p></div>`).join("")}</div>`;
}

const sectionConf = d => `<section class="band"><h2>${L("nginx applique ses règles", "nginx applies its rules")}</h2>
  <p class="intro">${L("Le serveur croise la proposition du client avec sa configuration. Voici ce qui a décidé de cette session.", "The server matches the client's offer against its configuration. Here is what decided this session.")}</p>
  ${d.capture ? decisions(d) : ""}
  <table class="stack"><thead><tr><th>${L("Directive nginx", "nginx directive")}</th><th>${L("Valeur sur ce serveur", "Value on this server")}</th><th>${L("Rôle", "Purpose")}</th></tr></thead><tbody>${d.configuration.map(x =>
    `<tr><th>${code(x.nom)}</th><td>${x.valeur ? esc(x.valeur).split(":").join(":<wbr>") : x.nom === "ssl_ecdh_curve" ? L("non définie, valeur par défaut d'OpenSSL", "not set, OpenSSL default") : L("non définie, valeur par défaut (off)", "not set, default value (off)")}</td><td>${esc(L(...DIRECTIVES[x.nom] ?? []))}</td></tr>`).join("")}</tbody></table>
  <p class="note" style="margin-top:16px">${L("Ces réglages sont lus dans les vrais fichiers nginx. Un scanner TLS externe peut déduire l'essentiel de cette liste, elle n'affaiblit donc pas le serveur. Les chemins, les clés et les versions exactes des logiciels ne sont pas publiés.",
    "These settings are read from the real nginx files. An external TLS scanner can work out most of this list, so publishing it does not weaken the server. Paths, keys and exact software versions are not published.")}</p></section>`;

function sectionServeur(c) {
  const s = c.server_hello, k = s.key_share, t = s.transport, hy = k && HYBRIDES[k.nom], enr = c.serveur_chiffre;
  const ROLES = {
    EncryptedExtensions: L("Paramètres complémentaires, dont le protocole applicatif choisi", "Additional parameters, including the selected application protocol"),
    Certificate: L("Certificat du site et certificat intermédiaire", "Site certificate and intermediate certificate"),
    CertificateVerify: L("Signature qui prouve que le serveur détient la clé privée", "Signature proving that the server holds the private key"),
    Finished: L("Contrôle d'intégrité de toute la négociation", "Integrity check of the whole negotiation"),
    ServerKeyExchange: L("Clé d'échange du serveur, signée", "The server's exchange key, signed"),
    ServerHelloDone: L("Fin de la réponse du serveur", "End of the server's response"),
  };
  const clair = c.messages_serveur.filter(m => m.nom !== "ServerHello"), tls13 = s.version === "TLS 1.3";
  const lignes = tls13 ? enr.enregistrements.map(e => ({...e, nom: e.nom ?? L("Contenu illisible", "Unreadable content"), role: ROLES[e.nom]})) : clair.map(m => ({...m, role: ROLES[m.nom]}));
  return `<section class="band"><h2>${L("Le serveur répond", "The server responds")}</h2>
  <p class="intro">${L(`Le ServerHello annonce les choix du serveur${k ? " et apporte sa moitié de l'échange de clés" : ""}.`, `The ServerHello announces the server's choices${k ? " and carries its half of the key exchange" : ""}.`)} ${tls13 ? L("Dès le message suivant, tout est chiffré.", "From the next message on, everything is encrypted.") : L("En TLS 1.2, la suite de la réponse reste en clair, certificat compris.", "In TLS 1.2, the rest of the response stays in clear text, including the certificate.")}</p>
  <div class="chiffres"><div><strong>${nb(s.taille)}</strong><span>${L("octets de ServerHello", "bytes of ServerHello")}</span></div>
  ${nombrePaquets(t)}
  ${enr.octets && tls13 ? `<div><strong>${nb(enr.octets)}</strong><span>${L("octets déjà chiffrés ensuite", "bytes that follow, already encrypted")}</span></div>` : ""}</div>
  ${composition(s, k?.pqc)}
  <div class="deux"><div><h3>${L("Choix annoncés en clair", "Choices announced in clear text")}</h3>${puces([{nom: s.version}, s.suite, ...(k ? [k] : [])])}
  <p>${hy ? L(`La réponse de ${nb(k.taille)} octets contient ${nb(hy[1])} octets de chiffré ${hy[4]} et ${nb(hy[2])} octets de clé ${hy[3]}. Les deux secrets sont combinés : il faudrait casser les deux algorithmes pour retrouver la clé de session.`,
      `The ${nb(k.taille)}-byte response contains ${nb(hy[1])} bytes of ${hy[4]} ciphertext and ${nb(hy[2])} bytes of ${hy[3]} key. The two secrets are combined: both algorithms would have to be broken to recover the session key.`)
    : k ? L(`Une clé de ${nb(k.taille)} octets, purement classique.`, `A ${nb(k.taille)}-byte key, purely classical.`)
      : L("En TLS 1.2, la clé d'échange du serveur arrive dans un message séparé, ServerKeyExchange.", "In TLS 1.2, the server's exchange key arrives in a separate message, ServerKeyExchange.")}</p>
  ${tls13 ? `<p class="note">${L(`Le champ « version » du ServerHello affiche toujours ${esc(s.version_heritee)}, pour ne pas perturber d'anciens équipements. La vraie version est dans l'extension supported_versions.`, `The "version" field of the ServerHello always shows ${esc(s.version_heritee)}, so as not to upset older devices. The real version is in the supported_versions extension.`)}</p>` : ""}
  ${c.hrr ? `<p>${L("Avant ce ServerHello, le serveur a envoyé un HelloRetryRequest : la négociation a coûté un aller-retour de plus.", "Before this ServerHello, the server sent a HelloRetryRequest: the negotiation cost one more round trip.")}</p>` : ""}</div>
  <div><h3>${tls13 ? L("Ce qui suit, chiffré", "What follows, encrypted") : L("Ce qui suit, en clair", "What follows, in clear text")}</h3>
  <table class="stack"><tbody>${lignes.map(e => `<tr><th>${esc(e.nom)}</th><td>${esc(e.role)}</td><td class="fixe">${octets(e.taille)}</td></tr>`).join("")}</tbody></table>
  ${tls13 && enr.enregistrements.some(e => e.nom) ? `<p class="note" style="margin-top:10px">${L("Le contenu n'est pas déchiffré. Les noms sont déduits de l'ordre imposé par la RFC 8446 et des tailles.", "The content is not decrypted. The names are inferred from the order set by RFC 8446 and from the sizes.")}</p>` : ""}</div></div>
  <details><summary>${L("Voir le ServerHello octet par octet", "View the ServerHello byte by byte")}</summary>${hexa(s.hex, k)}${k ? `<p class="note">${L(`Surligné : la part ${esc(k.nom)} du serveur.`, `Highlighted: the server's ${esc(k.nom)} key share.`)}</p>` : ""}</details></section>`;
}

function sectionResultat(d, pqc) {
  const c = d.capture, n = d.nginx, cert = d.certificats?.[0], hy = HYBRIDES[n.Groupe];
  const inconnu = L("inconnu", "unknown"), reprise = n.Reprise === "r";
  const lignes = [
    ["Version", n.Protocole?.replace("TLSv", "TLS "), L("Négociée", "Negotiated")],
    [L("Échange de clés", "Key exchange"), n.Groupe, pqc ? L("Hybride post-quantique : protège aussi contre un enregistrement déchiffré plus tard", "Post-quantum hybrid: also protects against traffic recorded now and decrypted later") : L("Classique : vulnérable à un futur ordinateur quantique assez puissant", "Classical: vulnerable to a sufficiently powerful future quantum computer")],
    [L("Chiffrement", "Encryption"), n.Suite, L("Symétrique. L'algorithme quantique de Grover l'affaiblit sans le casser", "Symmetric. Grover's quantum algorithm weakens it without breaking it")],
    [L("Authentification", "Authentication"), cert && cert.cle, cert?.pqc ? L("Post-quantique", "Post-quantum") : L("Classique. Une attaque devrait avoir lieu pendant la connexion : l'urgence est moindre", "Classical. An attack would have to take place during the connection: this is less urgent")],
    [L("Certificat", "Certificate"), cert && `${cert.sujet.CN ?? d.nom}, ${L("émis par", "issued by")} ${cert.emetteur.O ?? ""} ${cert.emetteur.CN ?? ""}`, cert && L(`Valable du ${date(cert.debut)} au ${date(cert.fin)}`, `Valid from ${date(cert.debut)} to ${date(cert.fin)}`)],
    [L("Protocole applicatif", "Application protocol"), n.ALPN ?? L("aucun", "none"), L("Choisi par ALPN", "Selected with ALPN")],
    [L("Reprise de session", "Session resumption"), reprise ? L("oui", "yes") : L("non", "no"), reprise ? L("Poignée de main abrégée, sans certificat", "Shortened handshake, without a certificate") : L("Poignée de main complète", "Full handshake")],
  ];
  if (c) lignes.push([L("Durée", "Duration"), `${ms(c.duree_ms)} ms`, L(`Du premier SYN à la fin de la poignée de main côté client, vue du serveur. Aller-retour réseau : ${ms(c.rtt_ms)} ms`, `From the first SYN to the end of the handshake on the client side, as seen by the server. Network round trip: ${ms(c.rtt_ms)} ms`)],
    [L("Volume total", "Total volume"), octets(c.total_client.octets_ip + c.total_serveur.octets_ip), L(`${paquets(c.total_client.paquets)} du client, ${nb(c.total_serveur.paquets)} du serveur, en-têtes IP et TCP compris`, `${paquets(c.total_client.paquets)} from the client, ${nb(c.total_serveur.paquets)} from the server, IP and TCP headers included`)]);
  const max = 1216 + 1120;
  return `<section class="band"><h2>${pqc ? L("Résultat : un échange de clés post-quantique", "Result: a post-quantum key exchange") : L("Résultat : une session chiffrée, mais pas post-quantique", "Result: an encrypted session, but not post-quantum")}</h2>
  <table class="stack"><tbody>${lignes.map(([a, b, x]) => `<tr><th>${a}</th><td><b>${esc(b ?? inconnu)}</b></td><td>${esc(x ?? "")}</td></tr>`).join("")}</tbody></table>
  <div class="deux" style="margin-top:36px"><div><h3>${L("Pourquoi agir dès maintenant sur l'échange de clés", "Why act on key exchange now")}</h3>
  <p>${L("Un attaquant peut enregistrer du trafic aujourd'hui et le déchiffrer le jour où il disposera d'un ordinateur quantique adapté. Une donnée qui doit rester confidentielle dix ans est donc déjà concernée.", "An attacker can record traffic today and decrypt it the day a suitable quantum computer is available. Data that must stay confidential for ten years is therefore already affected.")} ${pqc ? L("L'échange hybride de cette session répond à ce risque.", "The hybrid exchange used in this session addresses that risk.") : L("Cette session n'est pas protégée contre ce risque.", "This session is not protected against that risk.")}</p></div>
  <div><h3>${L("Le prix en octets", "The cost in bytes")}</h3><div class="comp">
  <div>${L("X25519 seul", "X25519 alone")}<span><i style="width:${64 / max * 100}%"></i>${octets(64)}</span></div>
  <div>X25519MLKEM768<span><i class="pqc" style="width:100%"></i>${octets(max)}</span></div></div>
  <p class="note">${L("Somme des clés échangées dans les deux sens (RFC 10024).", "Total size of the keys exchanged in both directions (RFC 10024).")}</p>
  <div class="comp"><div>${L("Signature ECDSA P-256", "ECDSA P-256 signature")}<span><i style="width:${64 / 3309 * 100}%"></i>≈ ${octets(64)}</span></div>
  <div>${L("Signature ML-DSA-65", "ML-DSA-65 signature")}<span><i class="pqc" style="width:100%"></i>${octets(3309)}</span></div></div>
  <p class="note">${L("Une seule signature (FIPS 186-5 et FIPS 204). Une poignée de main en contient plusieurs, une par certificat plus celle du serveur : c'est l'une des difficultés du passage aux certificats post-quantiques.", "A single signature (FIPS 186-5 and FIPS 204). A handshake contains several, one per certificate plus the server's own: this is one of the difficulties of moving to post-quantum certificates.")}</p></div></div></section>`;
}

const sectionEssais = d => `<section class="band"><h2>${L("Aller plus loin", "Going further")}</h2>
  <p class="intro">${L("Rejouez la connexion avec d'autres réglages, ou ouvrez la vôtre dans Wireshark.", "Replay the connection with other settings, or open yours in Wireshark.")}</p>
  <div class="actions">${d.capture?.pcap && !window.APERCU ? `<button id="pcap">${L("Télécharger ma poignée de main (.pcap)", "Download my handshake (.pcap)")}</button>` : ""}<button id="copie">${L("Copier les données (JSON)", "Copy the data (JSON)")}</button></div>
  ${d.capture?.pcap && !window.APERCU ? `<p class="note">${L("Le fichier contient votre adresse IP publique. Un paquet peut y paraître plus gros que 1 500 octets : le noyau du serveur regroupe les paquets avant de les montrer. Les nombres affichés sur cette page, eux, sont ceux du réseau.", "The file contains your public IP address. A packet may look larger than 1,500 bytes in it: the server's kernel groups packets before showing them. The numbers on this page are those of the network.")}</p>` : ""}
  <div class="deux"><div><h3>${L("Un client sans post-quantique", "A client without post-quantum")}</h3><pre># ${L("-groups : ne propose que X25519", "-groups: only offers X25519")}
openssl s_client -connect ${esc(d.nom)}:443 \\
  -servername ${esc(d.nom)} -groups X25519 &lt;/dev/null</pre><p>${L("Le serveur accepte et retombe sur un échange classique. La compatibilité est préservée.", "The server accepts and falls back to a classical exchange. Compatibility is preserved.")}</p></div>
  <div><h3>${L("Un client strictement post-quantique", "A strictly post-quantum client")}</h3><pre># ${L("OpenSSL 3.5 ou plus récent est nécessaire", "Requires OpenSSL 3.5 or later")}
openssl s_client -connect ${esc(d.nom)}:443 \\
  -servername ${esc(d.nom)} -groups X25519MLKEM768 &lt;/dev/null</pre><p>${L("Cherchez la ligne <code>Negotiated TLS1.3 group</code> dans la sortie.", "Look for the <code>Negotiated TLS1.3 group</code> line in the output.")}</p></div></div></section>`;

function affiche(d, exemple) {
  const c = d.capture?.client_hello && d.capture.server_hello ? d.capture : null, n = d.nginx;
  d = {...d, capture: c};
  const pqc = /MLKEM/i.test(n.Groupe ?? ""), qui = exemple ? L("Cette session", "This session") : L("Votre session", "Your session");
  $("titre").textContent = qui + (pqc ? L(" résiste à l'écoute quantique", " resists quantum eavesdropping") : L(" ne résiste pas à l'écoute quantique", " does not resist quantum eavesdropping"));
  $("resume").innerHTML = (exemple ? `${L("Exemple enregistré en laboratoire :", "Example recorded in the lab:")} ${esc(exemple)}. ` : "") + (pqc
    ? L("La clé de chiffrement a été négociée avec un algorithme post-quantique, combiné à un algorithme classique. L'identité du serveur, elle, est encore prouvée par une signature classique.", "The encryption key was negotiated with a post-quantum algorithm combined with a classical one. The server's identity is still proven by a classical signature.")
    : n.Protocole === "TLSv1.3" ? L("La session est bien chiffrée, mais la clé a été négociée avec un algorithme classique, car le client n'a pas proposé de groupe post-quantique que ce serveur accepte.", "The session is encrypted, but the key was negotiated with a classical algorithm, because the client did not offer a post-quantum group that this server accepts.")
      : L("La session est bien chiffrée, mais en TLS 1.2, une version où l'échange de clés post-quantique n'existe pas.", "The session is encrypted, but with TLS 1.2, a version in which post-quantum key exchange does not exist."));
  if (pqc && d.certificats?.[0]?.pqc) $("resume").textContent = L("L'échange de clés et le certificat sont tous deux post-quantiques.", "Both the key exchange and the certificate are post-quantum.");
  const taille = h => c && `${octets(h.taille)}, ${paquets(h.transport?.paquets ?? 0)}`;
  $("cles").innerHTML = [["Version", n.Protocole?.replace("TLSv", "TLS ")], [L("Échange de clés", "Key exchange"), n.Groupe, pqc], ["ClientHello", taille(c?.client_hello)], ["ServerHello", taille(c?.server_hello)]]
    .map(([a, b, q]) => `<div><dt>${a}</dt><dd><span class="${q ? "pqc" : ""}">${esc(b ?? L("non capturé", "not captured"))}</span></dd></div>`).join("");
  $("echelle").innerHTML = c ? echelle(c, exemple) : `<h3>${L("Paquets non disponibles", "Packets not available")}</h3><p>${L("La sonde n'a pas retrouvé cette connexion. Elle a peut-être été ouverte avant son démarrage. Attendez dix secondes sans recharger, puis rechargez la page.", "The probe did not find this connection. It may have been opened before the probe started. Wait ten seconds without reloading, then reload the page.")}</p>`;
  $("page").innerHTML = (c ? sectionClient(c, n.Groupe, exemple) : "") + sectionConf(d) + (c ? sectionServeur(c) : "") + sectionResultat(d, pqc) + sectionEssais(d);
  $("copie").onclick = async e => {
    const {pcap, ...reste} = c ?? {};
    try { await navigator.clipboard.writeText(JSON.stringify({...d, capture: c && reste}, null, 2)); e.target.textContent = L("Copié", "Copied"); }
    catch { e.target.textContent = L("Copie refusée par le navigateur", "The browser refused the copy"); }
  };
  if ($("pcap")) $("pcap").onclick = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(c.pcap), x => x.charCodeAt(0))], {type: "application/vnd.tcpdump.pcap"}));
    a.download = L("ma-poignee-de-main-tls.pcap", "my-tls-handshake.pcap");
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
}

// Version déployée : version.json est écrit sur le VPS par mettre-a-jour.sh
function afficheVersion(v) {
  if (!/^[0-9a-f]{40,64}$/.test(v?.commit)) return;
  const quand = new Date(v.installe).toLocaleString(region(), {dateStyle: "long", timeStyle: "short"});
  $("version").innerHTML = `${L("Version en ligne :", "Live version:")} <a href="https://github.com/Fabrice74/PQC-Lab/commit/${v.commit}">${code(v.commit.slice(0, 7))}</a>, ${L("installée le", "deployed on")} ${esc(quand)}.`;
}

async function demarre() {
  const lire = async (u, options) => { const r = await fetch(u, options); if (!r.ok) throw Error(r.status); return r.json(); };
  const sessions = [];
  let choix = -1, version = null, panne = false;

  // Affiche tout dans la langue courante, sans redemander la session au serveur
  const dessine = () => {
    document.documentElement.lang = langue;             // le CSS masque les textes fixes de l'autre langue
    document.title = L("Votre session TLS", "Your TLS session");
    $("choix").setAttribute("aria-label", L("Session affichée", "Displayed session"));
    $("echelle").setAttribute("aria-label", L("Paquets échangés pendant la poignée de main", "Packets exchanged during the handshake"));
    $("langue").textContent = L("English", "Français");
    $("langue").lang = L("en", "fr");
    $("choix").innerHTML = sessions.map((s, i) => `<button type="button" aria-pressed="${i === choix}">${esc(L(s.titre, s.titre_en))}</button>`).join("");
    [...$("choix").children].forEach((b, i) => b.onclick = () => { choix = i; dessine(); $("choix").children[i].focus(); });
    if (choix >= 0) affiche(sessions[choix].d, sessions[choix].detail && L(sessions[choix].detail, sessions[choix].detail_en));
    else if (panne) {
      $("titre").textContent = L("La sonde ne répond pas", "The probe is not responding");
      $("resume").textContent = L("Votre connexion est bien chiffrée, mais ses détails sont momentanément indisponibles. Les exemples ci-dessus restent consultables.", "Your connection is encrypted, but its details are temporarily unavailable. The examples above can still be viewed.");
    }
    afficheVersion(version);
  };
  $("langue").onclick = () => {
    langue = L("en", "fr");
    memoire.garde(langue);
    // Garde l'adresse cohérente avec la langue affichée, pour pouvoir la partager
    const u = new URL(location.href);
    u.searchParams.set("lang", langue);
    try { history.replaceState(null, "", u); } catch { /* aperçu intégré : adresse non modifiable */ }
    dessine();
  };
  dessine();

  if (!window.APERCU) {
    try { sessions.push({titre: "Votre session", titre_en: "Your session", d: await lire("api/session")}); }
    catch { panne = true; }
    // version.json n'existe pas avant la première mise à jour automatique
    version = await lire("version.json", {cache: "no-store"}).catch(() => null);
  }
  try { sessions.push(...(window.APERCU ?? await lire("exemples.json"))); } catch { /* les exemples sont facultatifs */ }
  if (sessions.length && !panne) choix = 0;
  dessine();
}
demarre();
}
