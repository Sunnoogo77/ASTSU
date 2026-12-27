"""Déduit le type d'appareil à partir des indices récoltés, et dit pourquoi."""
from __future__ import annotations

import platform
import re
from collections import defaultdict

from modules import os_detection
from modules.knowledge import port_info
from modules.network import is_random_mac

CATEGORIES = {
    "routeur": "Routeur / passerelle",
    "windows": "Poste Windows",
    "mac": "Mac",
    "linux": "Machine Linux",
    "iphone": "iPhone / iPad",
    "android": "Téléphone Android",
    "web": "Serveur web",
    "api": "API backend",
    "bdd": "Base de données",
    "fichiers": "Serveur de fichiers",
    "mail": "Serveur mail",
    "dns": "Serveur DNS",
    "imprimante": "Imprimante",
    "camera": "Caméra IP",
    "iot": "Objet connecté",
    "inconnu": "Appareil non identifié",
}

# Famille de service -> dessin qui la représente.
SERVICE_CATEGORY = {"web": "web", "api": "api", "bdd": "bdd", "mail": "mail",
                    "fichiers": "fichiers", "partage": "fichiers", "impression": "imprimante",
                    "camera": "camera", "iot": "iot"}


def service_categories(host):
    """Associe chaque catégorie de service proposée par la machine à ses ports."""
    offered = {}
    for result in host.open_ports:
        kind = result.kind or port_info(result.port, result.proto).kind
        if kind in SERVICE_CATEGORY:
            offered.setdefault(SERVICE_CATEGORY[kind], []).append(result.port)
    return offered


# (motif dans le nom de machine, catégorie). Un nom se change : indice moyen.
NAME_HINTS = [
    (r"iphone|ipad", "iphone"), (r"android|pixel|galaxy|redmi", "android"),
    (r"macbook|imac|mac-?mini", "mac"), (r"desktop-|laptop-|win(dows|10|11)", "windows"),
    (r"router|gateway|livebox|freebox|bbox|\bfw\b|firewall", "routeur"),
    (r"print|imprim", "imprimante"), (r"cam(era)?\b", "camera"),
    (r"\b(db|bdd|sql|mysql|postgres|mariadb|redis)\b", "bdd"), (r"\bapi\b", "api"),
    (r"\b(web|www|intranet)\b", "web"), (r"\b(nas|files?|fichiers)\b", "fichiers"),
    (r"\b(mail|smtp)\b", "mail"), (r"\bdns\b", "dns"),
]
VENDOR_HINTS = [
    (r"cisco|mikrotik|ubiquiti|netgear|tp-?link|juniper|sagemcom|freebox", "routeur"),
    (r"epson|brother|canon|lexmark|xerox", "imprimante"),
    (r"hikvision|dahua|axis", "camera"), (r"espressif|tuya|raspberr", "iot"),
    (r"synology|qnap", "fichiers"),
]


def guess_os(host):
    """Meilleure hypothèse sur le système, à partir des bannières puis du TTL."""
    banners = " ".join(f"{p.product} {p.banner}" for p in host.open_ports).lower()
    for word, name in (("ubuntu", "Linux (Ubuntu)"), ("debian", "Linux (Debian)"),
                       ("alpine", "Linux (Alpine)"), ("microsoft", "Windows"),
                       ("windows", "Windows")):
        if word in banners:
            return name
    ports = {p.port for p in host.open_ports}
    if 62078 in ports:
        return "iOS / iPadOS"
    if "apple" in host.vendor.lower() or ports & {548, 7000}:
        return "macOS ou iOS"
    if host.ttl:
        start = os_detection.initial_ttl(host.ttl)
        if start == 128:
            return "Windows (probable)"
        if start == 64:
            return "Famille Linux / Unix (probable)"
        return "Équipement réseau (probable)"
    return ""


def classify(host):
    """Remplit host.os, host.category, host.confidence et host.clues."""
    scores = defaultdict(int)
    clues = defaultdict(list)

    def hint(category, points, reason):
        scores[category] += points
        clues[category].append(reason)

    if host.is_gateway:
        hint("routeur", 10, "C'est la passerelle : le trafic vers l'extérieur passe par elle.")
    if host.is_self:
        own = {"Windows": "windows", "Darwin": "mac"}.get(platform.system(), "linux")
        hint(own, 20, "C'est la machine depuis laquelle tu lances ASTSU.")
    name = host.hostname.lower().replace("_", "-")
    for pattern, category in NAME_HINTS:
        if name and re.search(pattern, name):
            hint(category, 3, f"Son nom, « {host.hostname} », évoque ce type d'appareil.")
            break
    for pattern, category in VENDOR_HINTS:
        if re.search(pattern, host.vendor.lower()):
            hint(category, 3, f"Sa carte réseau est fabriquée par {host.vendor}.")
            break

    windows_ttl = bool(host.ttl and os_detection.initial_ttl(host.ttl) == 128)
    if windows_ttl:
        hint("windows", 3, f"TTL de {host.ttl} : Windows démarre à 128.")

    for result in host.open_ports:
        info = port_info(result.port, result.proto)
        kind = result.kind or info.kind
        label = f"Port {result.port} ouvert ({result.service or info.name})"
        if kind == "web":
            hint("web", 3, f"{label} : la machine sert des pages web.")
        elif kind == "api":
            hint("api", 6, f"{label} : elle répond en JSON, le langage des API.")
        elif kind == "bdd":
            hint("bdd", 5, f"{label} : c'est le port d'une base de données.")
        elif kind == "mail":
            hint("mail", 4, f"{label} : protocole de messagerie.")
        elif kind == "fichiers":
            hint("fichiers", 4, f"{label} : transfert de fichiers.")
        elif kind == "partage":
            hint("windows" if windows_ttl else "fichiers", 3, f"{label} : partage de fichiers.")
        elif kind == "windows" or result.port == 3389:
            hint("windows", 4, f"{label} : service propre à Windows.")
        elif kind == "impression":
            hint("imprimante", 5, f"{label} : protocole d'impression.")
        elif kind == "camera":
            hint("camera", 6, f"{label} : flux vidéo.")
        elif kind == "mobile":
            hint("iphone", 8, f"{label} : propre aux iPhone et iPad.")
        elif kind == "apple":
            hint("mac", 4, f"{label} : service Apple.")
        elif kind == "iot":
            hint("iot", 4, f"{label} : protocole d'objets connectés.")
        elif result.port == 53:
            hint("dns", 4, f"{label} : la machine répond aux questions DNS.")
        elif result.port == 22:
            hint("linux", 2, f"{label} : accès courant sur les machines Linux.")

    if "apple" in host.vendor.lower():
        hint("mac", 2, "Sa carte réseau est fabriquée par Apple.")

    host.os = guess_os(host)
    if scores:
        # À égalité, on garde la catégorie trouvée en premier.
        category = max(scores, key=scores.get)
        score = scores[category]
        host.category = category
        host.confidence = "élevée" if score >= 6 else "moyenne" if score >= 3 else "faible"
        host.clues = clues[category]
    else:
        host.category, host.confidence = "inconnu", ""
        if host.open_ports:
            names = ", ".join(f"{p.port} ({p.service or port_info(p.port, p.proto).name})"
                              for p in host.open_ports)
            host.clues = [f"Ouvert : {names}. Cela ne suffit pas à dire de quel appareil il s'agit."]
        else:
            host.clues = ["Aucun port ouvert ni nom parlant : cette machine en dit très peu sur elle."]
        if host.mac and is_random_mac(host.mac) and not host.vendor:
            host.clues.append("Adresse MAC aléatoire : typique d'un téléphone récent ou d'une "
                              "machine virtuelle.")
    return host
