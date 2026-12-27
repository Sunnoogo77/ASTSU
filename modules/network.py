"""Informations sur le réseau local et sur les cibles."""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
from collections import namedtuple

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

LocalNetwork = namedtuple("LocalNetwork", "ip network gateway interface")

# Au-delà, un balayage devient long et bruyant : on demande une plage plus petite.
MAX_HOSTS = 1024


class TargetError(ValueError):
    """Cible invalide, avec un message destiné à l'étudiant."""


def is_admin():
    """Vrai si ASTSU peut fabriquer ses propres paquets (root/administrateur)."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _to_ip(value):
    return value if isinstance(value, str) else str(ipaddress.ip_address(value))


def local_network(interface=None):
    """Trouve notre adresse, notre réseau et la passerelle dans la table de routage."""
    from scapy.all import conf

    candidates = []
    gateways = {}
    for net, mask, gateway, iface, address, _metric in conf.route.routes:
        name = str(getattr(iface, "name", iface))
        if interface and interface not in (name, str(iface)):
            continue
        if ipaddress.ip_address(address).is_loopback:
            continue
        if net == 0 and mask == 0:
            gateways.setdefault(name, _to_ip(gateway))
            continue
        prefix = bin(mask).count("1")
        network = ipaddress.ip_network((net, prefix), strict=False)
        if prefix >= 31 or prefix == 0 or network.is_multicast or network.is_link_local:
            continue
        if ipaddress.ip_address(address) in network:
            candidates.append((name, address, network))

    if not candidates:
        return None
    # L'interface qui mène à Internet passe en premier, puis les autres.
    candidates.sort(key=lambda c: c[0] not in gateways)
    name, address, network = candidates[0]
    return LocalNetwork(address, network, gateways.get(name), name)


def uses_arp(ip):
    """Vrai si l'adresse est un voisin direct joignable par ARP (faux à travers un VPN)."""
    from scapy.all import conf, get_if_hwaddr

    interface, _source, gateway = conf.route.route(ip)
    if gateway != "0.0.0.0":
        return False
    try:
        return get_if_hwaddr(interface) != "00:00:00:00:00:00"
    except Exception:  # Scapy lève des erreurs variées selon le système et l'interface
        return False


def resolve(target):
    """Transforme un nom ou une adresse en IPv4."""
    try:
        return socket.gethostbyname(target)
    except (OSError, UnicodeError):
        raise TargetError(
            f"« {target} » est introuvable. Vérifie l'orthographe, ou donne une adresse "
            "IPv4 comme 192.168.1.10."
        ) from None


def parse_network(text):
    try:
        network = ipaddress.IPv4Network(text, strict=False)
    except ValueError:
        raise TargetError(
            f"« {text} » n'est pas une plage IPv4 valide. Exemple : 192.168.1.0/24."
        ) from None
    if network.num_addresses > MAX_HOSTS:
        raise TargetError(
            f"{network} contient {network.num_addresses} adresses. Choisis une plage plus "
            "petite, par exemple un /24 (256 adresses)."
        )
    return network


def parse_ports(text):
    """Lit « 80 », « 22,80,443 » ou « 1-1024 »."""
    ports = set()
    try:
        for part in text.split(","):
            first, _, last = part.strip().partition("-")
            start, end = int(first), int(last or first)
            if not 1 <= start <= end <= 65535:
                raise ValueError
            ports.update(range(start, end + 1))
    except ValueError:
        raise TargetError(
            f"« {text} » n'est pas une liste de ports valide. Exemples : 80, 22,80,443 ou "
            "1-1024 (les ports vont de 1 à 65535)."
        ) from None
    return sorted(ports)


def is_public(address):
    """Vrai si l'adresse ou la plage sort des réseaux privés."""
    if isinstance(address, ipaddress.IPv4Network):
        return not (address.is_private or address.is_loopback)
    ip = ipaddress.ip_address(address)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local)


def is_local_address(ip):
    """Vrai si l'adresse appartient à la machine qui lance ASTSU."""
    if ipaddress.ip_address(ip).is_loopback:
        return True
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((ip, 0))
        return True
    except OSError:
        return False


def is_random_mac(mac):
    """Le 2e bit du premier octet signale une adresse MAC choisie par logiciel."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0b10)
    except ValueError:
        return False


# Préfixes « choisis par logiciel » mais connus : ce sont des machines virtuelles.
VIRTUAL_MACS = {"52:54:00": "QEMU/KVM, virtuel", "02:42": "Docker, virtuel"}


def vendor_of(mac):
    """Fabricant de la carte réseau, d'après les premiers octets de l'adresse MAC."""
    for prefix, name in VIRTUAL_MACS.items():
        if mac.lower().startswith(prefix):
            return name
    if not mac or is_random_mac(mac):
        return ""
    from scapy.all import conf
    try:
        name = conf.manufdb._get_manuf(mac)
    except (AttributeError, KeyError, TypeError):
        return ""
    return "" if name.lower() == mac.lower() else name
