"use strict";
{
const $ = id => document.getElementById(id);
// Tout ce qui vient du réseau (SNI, ALPN, certificat…) est du texte, jamais du HTML
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const nb = n => Number(n).toLocaleString("fr-FR");
const ms = n => Number(n).toLocaleString("fr-FR", {maximumFractionDigits: n < 10 ? 2 : 1});
const pl = (n, mot) => `${nb(n)} ${mot}${n > 1 ? "s" : ""}`;
const code = v => `<code>${esc(v)}</code>`;

// Tailles fixées par les normes : [clé publique ML-KEM du client, chiffré ML-KEM du serveur, part classique]
const HYBRIDES = {
  X25519MLKEM768: [1184, 1088, 32, "X25519", "ML-KEM-768"],
  SecP256r1MLKEM768: [1184, 1088, 65, "P-256", "ML-KEM-768"],
  SecP384r1MLKEM1024: [1568, 1568, 97, "P-384", "ML-KEM-1024"],
};
const TUPLES = [["X25519MLKEM768"], ["X25519", "secp256r1"], ["X448", "secp384r1", "secp521r1"], ["ffdhe2048", "ffdhe3072"]];
const DIRECTIVES = {
  http2: "Autorise HTTP/2, négocié par ALPN pendant la poignée de main.",
  ssl_protocols: "Versions acceptées. Le post-quantique n'existe qu'en TLS 1.3.",
  ssl_ciphers: "Suites acceptées en TLS 1.2 seulement. En TLS 1.3, OpenSSL utilise ses trois suites par défaut.",
  ssl_prefer_server_ciphers: "off : pour la suite, le serveur suit l'ordre de préférence du client.",
  ssl_ecdh_curve: "Groupes d'échange de clés. C'est ici que se joue le post-quantique.",
  ssl_conf_command: "Réglage transmis directement à OpenSSL.",
  ssl_session_cache: "Mémorise les sessions pour les reprendre sans refaire toute l'authentification.",
  ssl_session_timeout: "Durée pendant laquelle une session peut être reprise.",
  ssl_session_tickets: "off : la session reste dans la mémoire du serveur, au lieu d'être confiée au client dans un ticket chiffré.",
  ssl_early_data: "0-RTT, désactivé par défaut car il expose au rejeu.",
};

const puces = (liste, classe = () => "", suffixe = () => "") => `<ul class="puces">${liste.map(x =>
  `<li class="${x.grease ? "grease" : ""} ${x.pqc ? "pqc" : ""} ${classe(x)}">${esc(x.nom)}${suffixe(x)}</li>`).join("")}</ul>`;

function echelle(c, exemple) {
  const lignes = c.paquets.map(p => {
    const noms = p.contenu.map(e => {
      const nom = e.chiffre && !["EncryptedExtensions", "Certificate", "CertificateVerify", "Finished"].includes(e.nom) ? "données chiffrées" : e.nom;
      return {nom: nom + (e.debut && e.fin ? "" : e.debut ? " (début)" : e.fin ? " (fin)" : " (suite)"), hello: /Hello$|Retry/.test(e.nom), chiffre: e.chiffre};
    });
    const uniques = noms.filter((n, i) => noms.findIndex(m => m.nom === n.nom) === i);
    const clair = uniques.filter(n => !n.chiffre).map(n => n.hello ? `<b>${esc(n.nom)}</b>` : esc(n.nom)).join(", ");
    const secret = uniques.filter(n => n.chiffre).map(n => esc(n.nom)).join(", ");
    const texte = clair + (clair && secret ? "<br>" : "") + (secret ? `chiffré : ${secret}` : "") || esc(p.flags.join(", "));
    const q = p.contenu.some(e => e.pqc);
    return `<div class="pas ${p.sens} ${q ? "q" : ""} ${p.charge ? "" : "ack"}"><time>${ms(p.t_ms)} ms</time><div>
      <p>${texte} <small class="fixe">${p.charge ? `${nb(p.charge)} octets, ${pl(p.segments, "paquet")}` : ""}${p.retransmis ? ", retransmis" : ""}</small></p>
      <div class="fleche" style="--h:${Math.min(2 + p.charge / 220, 14).toFixed(1)}px"><i></i></div></div></div>`;
  }).join("");
  return `<div class="poles"><span>${exemple ? "Client" : "Votre navigateur"}</span><span>nginx</span></div>${lignes}`;
}

// Barre empilée : où partent les octets d'un Hello
function composition(h, keyShare) {
  const exts = [...h.extensions].sort((a, b) => b.taille - a.taille);
  const parts = [], reste = [];
  for (const e of exts) (e.nom === "key_share" || (parts.length < 4 && e.taille > h.taille * .04) ? parts : reste).push(e);
  parts.sort((a, b) => (b.nom === "key_share") - (a.nom === "key_share"));
  const autres = h.taille - parts.reduce((s, e) => s + e.taille, 0);
  const li = [...parts.map(e => [e.nom, e.taille, e.nom === "key_share" && keyShare ? "q" : ""]), ["en-tête, suites et autres extensions", autres, "r"]];
  return `<div class="barre" role="img" aria-label="Répartition des octets">${li.map(([, t, k]) =>
    `<i class="${k === "q" ? "pqc" : k === "r" ? "reste" : ""}" style="width:${t / h.taille * 100}%"></i>`).join("")}</div>
    <ul class="part">${li.map(([n, t, k]) => `<li class="${k}">${esc(n)} : ${nb(t)} octets (${Math.round(t / h.taille * 100)} %)</li>`).join("")}</ul>`;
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

function sectionClient(c, groupe, exemple) {
  const h = c.client_hello, t = h.transport, q = h.key_shares.some(k => k.pqc);
  const grosse = [...h.key_shares].sort((a, b) => b.taille - a.taille)[0];
  const sigPqc = h.signatures.some(s => s.pqc);
  const part = c.premier_client_hello;
  return `<section class="band"><h2>${exemple ? "Le client" : "Votre navigateur"} propose</h2>
  <p class="intro">Le ClientHello ouvre la négociation. Il circule en clair : tout équipement placé sur le chemin peut le lire.</p>
  <div class="chiffres"><div><strong>${nb(h.taille)}</strong><span>octets de ClientHello</span></div>
  <div><strong>${t ? nb(t.paquets) : "?"}</strong><span>${t?.paquets > 1 ? "paquets TCP nécessaires" : "paquet TCP suffit"}</span></div>
  <div><strong>${nb(h.key_shares.reduce((s, k) => s + k.taille, 0))}</strong><span>octets de clés publiques</span></div></div>
  ${composition(h, q)}
  ${t?.paquets > 1 ? `<p>Ce ClientHello ne tient pas dans un seul paquet (MSS annoncé : ${nb(c.mss.serveur)} octets par le serveur, options TCP comprises). Certains équipements qui attendaient un ClientHello en un seul paquet le bloquent ou le laissent passer sans l'analyser : c'est un point à tester sur les pare-feux et proxys. Voir <a href="https://tldr.fail/">tldr.fail</a>.</p>` : ""}
  ${part ? `<p>C'est le <b>deuxième</b> ClientHello. Le premier (${nb(part.taille)} octets) ne contenait qu'une clé ${part.key_shares.map(k => code(k.nom)).join(", ")}, et le serveur a demandé autre chose.</p>` : ""}
  <div class="deux">
  <div class="pile"><div><h3>Groupes d'échange de clés</h3>${puces(h.groupes, g => g.nom === groupe ? "choisi" : "", g => {
    const k = h.key_shares.find(k => k.code === g.code); return k && !g.grease ? ` <small>+ clé de ${nb(k.taille)} octets</small>` : ""; })}
  <p>Dans l'ordre de préférence du navigateur. Pour gagner un aller-retour, il envoie déjà une clé publique pour les groupes qu'il juge probables. En jaune : post-quantique. Encadré : le groupe retenu.</p></div>
  <div><h3>Signatures acceptées</h3>${puces(h.signatures)}
  <p>${sigPqc ? "Ce client annonce savoir vérifier ML-DSA, une signature post-quantique (en jaune). Pour l'utiliser, il faudrait en plus que ce site possède un certificat ML-DSA émis par une autorité que le client reconnaît." : "Aucune signature post-quantique (ML-DSA) : ce client refuserait un certificat post-quantique. L'authentification reste donc classique pour l'instant."}</p></div>
  <div><h3>Le reste de la demande</h3>
  <p>Site demandé (SNI) : ${code(h.sni)}, lisible par tous${h.ech ? ". L'extension ECH, qui sert à le masquer, est présente ici, mais ce serveur ne la gère pas" : ""}.<br>
  Protocoles applicatifs (ALPN) : ${h.alpn.length ? h.alpn.map(code).join(", ") : "aucun"}.<br>
  ${h.compression_certificat.length ? `Compression de certificat acceptée : ${h.compression_certificat.map(code).join(", ")}.<br>` : ""}
  Empreinte JA4 : ${code(h.ja4)}</p>
  <p class="note">JA4 résume le ClientHello. Des pare-feux et des services anti-robots s'en servent pour reconnaître un type de client, sans rien déchiffrer.${h.suites.some(s => s.grease) ? " Les valeurs GREASE sont des leurres ajoutés par le navigateur pour vérifier que les serveurs ignorent bien ce qu'ils ne connaissent pas (RFC 8701)." : ""}</p></div></div>
  <div><h3>Versions et suites</h3>${puces(h.versions.length ? h.versions : [{nom: h.version_heritee}])}${puces(h.suites, s => s.code === c.server_hello?.suite.code ? "choisi" : "")}
  <p>En TLS 1.3, une suite (<code>TLS_AES…</code>) ne dit rien de l'échange de clés ni du certificat. Celles qui contiennent <code>_WITH_</code> servent à TLS 1.2.</p></div>
  </div>
  <details><summary>Voir le ClientHello octet par octet</summary>${hexa(h.hex, grosse)}<p class="note">Surligné : la clé publique ${esc(grosse?.nom ?? "")}.</p></details></section>`;
}

function decisions(d) {
  const c = d.capture, h = c.client_hello, s = c.server_hello, conf = Object.fromEntries(d.configuration.map(x => [x.nom, x.valeur]));
  const versions = (h.versions.length ? h.versions : [{nom: h.version_heritee}]).filter(v => !v.grease).map(v => v.nom);
  const groupes = h.groupes.map(g => g.nom), tls13 = s.version === "TLS 1.3", r = [];
  r.push(["Version", `Le client propose ${versions.map(code).join(", ")}. Le serveur accepte ${code(conf.ssl_protocols ?? "TLSv1.2 TLSv1.3")}.`, `La plus haute version commune : ${s.version}.`]);
  if (d.nginx.Groupe && !conf.ssl_ecdh_curve && tls13) {
    const i = TUPLES.findIndex(t => t.some(g => groupes.includes(g)));
    r.push(["Groupe", `Aucune liste n'est imposée dans nginx, donc OpenSSL 3.5 applique la sienne, par rangs : ${TUPLES.slice(0, 2).map(t => t.map(code).join(" ou ")).join(", puis ")}, puis d'autres. ${i === 0 ? "Le client connaît le premier rang." : "Le client ne connaît pas le premier rang."}`,
      `${d.nginx.Groupe}${c.hrr ? ", quitte à demander une nouvelle clé au client (HelloRetryRequest)" : ", dont la clé était déjà dans le ClientHello"}.`]);
  } else if (d.nginx.Groupe) {
    r.push(["Groupe", tls13 ? `Liste imposée dans nginx : ${code(conf.ssl_ecdh_curve)}.` : "En TLS 1.2, les groupes post-quantiques ne sont pas utilisables, même si les deux côtés les connaissent.", `${d.nginx.Groupe}.`]);
  }
  r.push(["Suite", conf.ssl_prefer_server_ciphers === "on" ? "Le serveur impose son ordre de préférence." : `Le serveur suit l'ordre du client (${code("ssl_prefer_server_ciphers off")}).`, `${s.suite.nom}.`]);
  const cert = d.certificats?.[0];
  if (cert) r.push(["Certificat", c.server_hello.psk ? "Session reprise : client et serveur partagent déjà un secret issu d'une visite précédente." : `Le serveur possède une clé ${esc(cert.cle)}. Il doit signer avec un algorithme que le client accepte.`,
    s.psk ? "Aucun certificat renvoyé." : tls13 && cert.signature_tls ? `Signature ${cert.signature_tls}, imposée par le type de clé.` : "Signature avec la clé du certificat."]);
  return `<div class="regles">${r.map(([a, b, f]) => `<div><h3>${a}</h3><p>${b}</p><p class="fin">${esc(f)}</p></div>`).join("")}</div>`;
}

const sectionConf = d => `<section class="band"><h2>nginx applique ses règles</h2>
  <p class="intro">Le serveur croise la proposition du client avec sa configuration. Voici ce qui a décidé de cette session.</p>
  ${d.capture ? decisions(d) : ""}
  <table class="stack"><thead><tr><th>Directive nginx</th><th>Valeur sur ce serveur</th><th>Rôle</th></tr></thead><tbody>${d.configuration.map(x =>
    `<tr><th>${code(x.nom)}</th><td>${x.valeur ? esc(x.valeur).split(":").join(":<wbr>") : `non définie, valeur par défaut${x.nom === "ssl_ecdh_curve" ? " d'OpenSSL" : " (off)"}`}</td><td>${esc(DIRECTIVES[x.nom])}</td></tr>`).join("")}</tbody></table>
  <p class="note" style="margin-top:16px">Ces réglages sont lus dans les vrais fichiers nginx. Un scanner TLS externe peut déduire l'essentiel de cette liste, elle n'affaiblit donc pas le serveur. Les chemins, les clés et les versions exactes des logiciels ne sont pas publiés.</p></section>`;

function sectionServeur(c) {
  const s = c.server_hello, k = s.key_share, t = s.transport, hy = k && HYBRIDES[k.nom], enr = c.serveur_chiffre;
  const ROLES = {EncryptedExtensions: "Paramètres complémentaires, dont le protocole applicatif choisi", Certificate: "Certificat du site et certificat intermédiaire", CertificateVerify: "Signature qui prouve que le serveur détient la clé privée", Finished: "Contrôle d'intégrité de toute la négociation",
    ServerKeyExchange: "Clé d'échange du serveur, signée", ServerHelloDone: "Fin de la réponse du serveur"};
  const clair = c.messages_serveur.filter(m => m.nom !== "ServerHello");
  return `<section class="band"><h2>Le serveur répond</h2>
  <p class="intro">Le ServerHello annonce les choix du serveur${k ? " et apporte sa moitié de l'échange de clés" : ""}. ${s.version === "TLS 1.3" ? "Dès le message suivant, tout est chiffré." : "En TLS 1.2, la suite de la réponse reste en clair, certificat compris."}</p>
  <div class="chiffres"><div><strong>${nb(s.taille)}</strong><span>octets de ServerHello</span></div>
  <div><strong>${t ? nb(t.paquets) : "?"}</strong><span>${t?.paquets > 1 ? "paquets TCP nécessaires" : "paquet TCP suffit"}</span></div>
  ${enr.octets && s.version === "TLS 1.3" ? `<div><strong>${nb(enr.octets)}</strong><span>octets déjà chiffrés ensuite</span></div>` : ""}</div>
  ${composition(s, k?.pqc)}
  <div class="deux"><div><h3>Choix annoncés en clair</h3>${puces([{nom: s.version}, s.suite, ...(k ? [k] : [])])}
  ${hy ? `<p>La réponse de ${nb(k.taille)} octets contient ${nb(hy[1])} octets de chiffré ${hy[4]} et ${nb(hy[2])} octets de clé ${hy[3]}. Les deux secrets sont combinés : il faudrait casser les deux algorithmes pour retrouver la clé de session.</p>` : k ? `<p>Une clé de ${nb(k.taille)} octets, purement classique.</p>` : "<p>En TLS 1.2, la clé d'échange du serveur arrive dans un message séparé, ServerKeyExchange.</p>"}
  ${s.version === "TLS 1.3" ? `<p class="note">Le champ « version » du ServerHello affiche toujours ${esc(s.version_heritee)}, pour ne pas perturber d'anciens équipements. La vraie version est dans l'extension supported_versions.</p>` : ""}
  ${c.hrr ? "<p>Avant ce ServerHello, le serveur a envoyé un HelloRetryRequest : la négociation a coûté un aller-retour de plus.</p>" : ""}</div>
  <div><h3>${s.version === "TLS 1.3" ? "Ce qui suit, chiffré" : "Ce qui suit, en clair"}</h3>
  <table class="stack"><tbody>${s.version === "TLS 1.3" ? enr.enregistrements.map(e => `<tr><th>${esc(e.nom ?? "Contenu illisible")}</th><td>${esc(ROLES[e.nom] ?? "")}</td><td class="fixe">${nb(e.taille)} octets</td></tr>`).join("") : clair.map(m => `<tr><th>${esc(m.nom)}</th><td>${esc(ROLES[m.nom] ?? (m.nom === "Certificate" ? ROLES.Certificate : ""))}</td><td class="fixe">${nb(m.taille)} octets</td></tr>`).join("")}</tbody></table>
  ${s.version === "TLS 1.3" && enr.enregistrements.some(e => e.nom) ? `<p class="note" style="margin-top:10px">Le contenu n'est pas déchiffré. Les noms sont déduits de l'ordre imposé par la RFC 8446 et des tailles.</p>` : ""}</div></div>
  <details><summary>Voir le ServerHello octet par octet</summary>${hexa(s.hex, k)}${k ? `<p class="note">Surligné : la part ${esc(k.nom)} du serveur.</p>` : ""}</details></section>`;
}

function sectionResultat(d, pqc) {
  const c = d.capture, n = d.nginx, cert = d.certificats?.[0], hy = HYBRIDES[n.Groupe];
  const lignes = [
    ["Version", n.Protocole?.replace("TLSv", "TLS "), "Négociée"],
    ["Échange de clés", n.Groupe, pqc ? "Hybride post-quantique : protège aussi contre un enregistrement déchiffré plus tard" : "Classique : vulnérable à un futur ordinateur quantique assez puissant"],
    ["Chiffrement", n.Suite, "Symétrique. L'algorithme quantique de Grover l'affaiblit sans le casser"],
    ["Authentification", cert && cert.cle, cert?.pqc ? "Post-quantique" : "Classique. Une attaque devrait avoir lieu pendant la connexion : l'urgence est moindre"],
    ["Certificat", cert && `${cert.sujet.CN ?? d.nom}, émis par ${cert.emetteur.O ?? ""} ${cert.emetteur.CN ?? ""}`, cert && `Valable du ${date(cert.debut)} au ${date(cert.fin)}`],
    ["Protocole applicatif", n.ALPN ?? "aucun", "Choisi par ALPN"],
    ["Reprise de session", n.Reprise === "r" ? "oui" : "non", n.Reprise === "r" ? "Poignée de main abrégée, sans certificat" : "Poignée de main complète"],
  ];
  if (c) lignes.push(["Durée", `${ms(c.duree_ms)} ms`, `Du premier SYN à la fin de la poignée de main côté client, vue du serveur. Aller-retour réseau : ${ms(c.rtt_ms)} ms`],
    ["Volume total", `${nb(c.total_client.octets_ip + c.total_serveur.octets_ip)} octets`, `${pl(c.total_client.paquets, "paquet")} du client, ${nb(c.total_serveur.paquets)} du serveur, en-têtes IP et TCP compris`]);
  const max = 1216 + 1120;
  return `<section class="band"><h2>${pqc ? "Résultat : un échange de clés post-quantique" : "Résultat : une session chiffrée, mais pas post-quantique"}</h2>
  <table class="stack"><tbody>${lignes.map(([a, b, x]) => `<tr><th>${a}</th><td><b>${esc(b ?? "inconnu")}</b></td><td>${esc(x ?? "")}</td></tr>`).join("")}</tbody></table>
  <div class="deux" style="margin-top:36px"><div><h3>Pourquoi agir dès maintenant sur l'échange de clés</h3>
  <p>Un attaquant peut enregistrer du trafic aujourd'hui et le déchiffrer le jour où il disposera d'un ordinateur quantique adapté. Une donnée qui doit rester confidentielle dix ans est donc déjà concernée. ${pqc ? "L'échange hybride de cette session répond à ce risque." : "Cette session n'est pas protégée contre ce risque."}</p></div>
  <div><h3>Le prix en octets</h3><div class="comp">
  <div>X25519 seul<span><i style="width:${64 / max * 100}%"></i>64 octets</span></div>
  <div>X25519MLKEM768<span><i class="pqc" style="width:100%"></i>${nb(max)} octets</span></div></div>
  <p class="note">Somme des clés échangées dans les deux sens (RFC 10024).</p>
  <div class="comp"><div>Signature ECDSA P-256<span><i style="width:${64 / 3309 * 100}%"></i>≈ 64 octets</span></div>
  <div>Signature ML-DSA-65<span><i class="pqc" style="width:100%"></i>${nb(3309)} octets</span></div></div>
  <p class="note">Une seule signature (FIPS 186-5 et FIPS 204). Une poignée de main en contient plusieurs, une par certificat plus celle du serveur : c'est l'une des difficultés du passage aux certificats post-quantiques.</p></div></div></section>`;
}
const date = s => s.split("-").reverse().join(".");

const sectionEssais = d => `<section class="band"><h2>Aller plus loin</h2>
  <p class="intro">Rejouez la connexion avec d'autres réglages, ou ouvrez la vôtre dans Wireshark.</p>
  <div class="actions">${d.capture?.pcap && !window.APERCU ? `<button id="pcap">Télécharger ma poignée de main (.pcap)</button>` : ""}<button id="copie">Copier les données (JSON)</button></div>
  ${d.capture?.pcap && !window.APERCU ? `<p class="note">Le fichier contient votre adresse IP publique. Un paquet peut y paraître plus gros que 1 500 octets : le noyau du serveur regroupe les paquets avant de les montrer. Les nombres affichés sur cette page, eux, sont ceux du réseau.</p>` : ""}
  <div class="deux"><div><h3>Un client sans post-quantique</h3><pre># -groups : ne propose que X25519
openssl s_client -connect ${esc(d.nom)}:443 \\
  -servername ${esc(d.nom)} -groups X25519 &lt;/dev/null</pre><p>Le serveur accepte et retombe sur un échange classique. La compatibilité est préservée.</p></div>
  <div><h3>Un client strictement post-quantique</h3><pre># OpenSSL 3.5 ou plus récent est nécessaire
openssl s_client -connect ${esc(d.nom)}:443 \\
  -servername ${esc(d.nom)} -groups X25519MLKEM768 &lt;/dev/null</pre><p>Cherchez la ligne <code>Negotiated TLS1.3 group</code> dans la sortie.</p></div></div></section>`;

function affiche(d, exemple) {
  const c = d.capture?.client_hello && d.capture.server_hello ? d.capture : null, n = d.nginx;
  d = {...d, capture: c};
  const pqc = /MLKEM/i.test(n.Groupe ?? ""), qui = exemple ? "Cette session" : "Votre session";
  $("titre").textContent = pqc ? `${qui} résiste à l'écoute quantique` : `${qui} ne résiste pas à l'écoute quantique`;
  $("resume").innerHTML = (exemple ? `Exemple enregistré en laboratoire : ${esc(exemple)}. ` : "") + (pqc
    ? "La clé de chiffrement a été négociée avec un algorithme post-quantique, combiné à un algorithme classique. L'identité du serveur, elle, est encore prouvée par une signature classique."
    : n.Protocole === "TLSv1.3" ? "La session est bien chiffrée, mais la clé a été négociée avec un algorithme classique, car le client n'a pas proposé de groupe post-quantique que ce serveur accepte."
      : "La session est bien chiffrée, mais en TLS 1.2, une version où l'échange de clés post-quantique n'existe pas.");
  if (pqc && d.certificats?.[0]?.pqc) $("resume").textContent = "L'échange de clés et le certificat sont tous deux post-quantiques.";
  $("cles").innerHTML = [["Version", n.Protocole?.replace("TLSv", "TLS ")], ["Échange de clés", n.Groupe, pqc], ["ClientHello", c && `${nb(c.client_hello.taille)} octets, ${pl(c.client_hello.transport?.paquets ?? 0, "paquet")}`], ["ServerHello", c && `${nb(c.server_hello.taille)} octets, ${pl(c.server_hello.transport?.paquets ?? 0, "paquet")}`]]
    .map(([a, b, q]) => `<div><dt>${a}</dt><dd><span class="${q ? "pqc" : ""}">${esc(b ?? "non capturé")}</span></dd></div>`).join("");
  $("echelle").innerHTML = c ? echelle(c, exemple) : `<h3>Paquets non disponibles</h3><p>La sonde n'a pas retrouvé cette connexion. Elle a peut-être été ouverte avant son démarrage. Attendez dix secondes sans recharger, puis rechargez la page.</p>`;
  $("page").innerHTML = (c ? sectionClient(c, n.Groupe, exemple) : "") + sectionConf(d) + (c ? sectionServeur(c) : "") + sectionResultat(d, pqc) + sectionEssais(d);
  $("copie").onclick = async e => {
    const {pcap, ...reste} = c ?? {};
    try { await navigator.clipboard.writeText(JSON.stringify({...d, capture: c && reste}, null, 2)); e.target.textContent = "Copié"; }
    catch { e.target.textContent = "Copie refusée par le navigateur"; }
  };
  if ($("pcap")) $("pcap").onclick = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([Uint8Array.from(atob(c.pcap), x => x.charCodeAt(0))], {type: "application/vnd.tcpdump.pcap"}));
    a.download = "ma-poignee-de-main-tls.pcap";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  };
}

async function demarre() {
  const lire = async u => { const r = await fetch(u); if (!r.ok) throw Error(r.status); return r.json(); };
  const sessions = [];
  if (!window.APERCU) {
    try { sessions.push({titre: "Votre session", d: await lire("api/session")}); }
    catch { $("titre").textContent = "La sonde ne répond pas"; $("resume").textContent = "Votre connexion est bien chiffrée, mais ses détails sont momentanément indisponibles. Les exemples ci-dessus restent consultables."; }
  }
  try { sessions.push(...(window.APERCU ?? await lire("exemples.json")).map(x => ({...x, exemple: x.detail}))); } catch { /* les exemples sont facultatifs */ }
  const montre = i => {
    affiche(sessions[i].d, sessions[i].exemple);
    [...$("choix").children].forEach((b, j) => b.setAttribute("aria-pressed", i === j));
  };
  $("choix").innerHTML = sessions.map(s => `<button type="button" aria-pressed="false">${esc(s.titre)}</button>`).join("");
  [...$("choix").children].forEach((b, i) => b.onclick = () => montre(i));
  if (sessions.length && (!sessions[0].exemple || window.APERCU)) montre(0);
}
demarre();
}
