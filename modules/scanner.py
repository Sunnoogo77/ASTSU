"""Moteur de scan : découverte des machines et état des ports."""
from __future__ import annotations

import errno
import ipaddress
import random
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from modules import network
from modules.models import CLOSED, FILTERED, OPEN, OPEN_FILTERED, Host, PortResult, clean

WORKERS = 100
# Un système limite ses refus ICMP (souvent 1 par seconde) : en UDP, on ralentit pour les recevoir.
UDP_WORKERS = 4
# Plusieurs machines sont analysées à la fois. macOS n'autorise que 256 fichiers ouverts par
# programme : ce compteur commun garantit de rester en dessous.
_CONNECTIONS = threading.BoundedSemaphore(WORKERS)
# Windows réessaie pendant environ 2 secondes avant d'admettre qu'un port est fermé. Avec une
# attente plus courte, ce port fermé passerait pour filtré.
MIN_CONNECT_TIMEOUT = 3 if sys.platform == "win32" else 0
# Ports testés pour savoir si une machine est allumée quand on n'est pas root.
PROBE_PORTS = (80, 443, 22, 445, 53, 8080, 3306, 62078)

# En UDP, un service ne répond que si on lui parle sa langue.
UDP_PAYLOADS = {
    # Requête DNS : « qui sont les serveurs racine ? »
    53: b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01",
    123: b"\x1b" + 47 * b"\x00",
}


def _nothing(_count=1):
    """Suivi de progression par défaut : ne fait rien."""


# --- Ports -----------------------------------------------------------------

def connect_port(ip, port, timeout):
    """TCP connect : on établit une vraie connexion, comme un navigateur."""
    with _CONNECTIONS, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(max(timeout, MIN_CONNECT_TIMEOUT))
        try:
            sock.connect((ip, port))
            return PortResult(port, OPEN, reason="SYN-ACK reçu")
        except ConnectionRefusedError:
            return PortResult(port, CLOSED, reason="RST reçu")
        except socket.timeout:
            return PortResult(port, FILTERED, reason="aucune réponse")
        except OSError as error:
            if error.errno in (errno.EMFILE, errno.ENFILE):
                raise
            return PortResult(port, FILTERED, reason="machine ou réseau injoignable")


def udp_port(ip, port, timeout):
    """UDP : pas de poignée de main, donc le silence reste ambigu."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            for _ in range(3):  # un message UDP peut se perdre : on insiste
                sock.send(UDP_PAYLOADS.get(port, b"\x00"))
                try:
                    sock.recv(1024)
                    return PortResult(port, OPEN, "UDP", "réponse UDP reçue")
                except socket.timeout:
                    continue
            return PortResult(port, OPEN_FILTERED, "UDP", "aucune réponse")
        except (ConnectionRefusedError, ConnectionResetError):
            return PortResult(port, CLOSED, "UDP", "ICMP « port injoignable »")
        except OSError:
            return PortResult(port, FILTERED, "UDP", "machine ou réseau injoignable")


def syn_ports(ip, ports, timeout, interface=None, progress=_nothing):
    """SYN (« demi-ouvert ») : on n'achève jamais la poignée de main.

    Le noyau reçoit un SYN-ACK qu'il n'attendait pas et envoie lui-même le RST.
    """
    from scapy.all import ICMP, IP, TCP, getmacbyip, sr

    if network.uses_arp(ip) and getmacbyip(ip) is None:  # personne à cette adresse sur le réseau local
        progress(len(ports))
        return [PortResult(p, FILTERED, reason="aucune réponse") for p in ports]
    results = []
    options = {"iface": interface} if interface else {}
    for start in range(0, len(ports), 500):
        chunk = ports[start:start + 500]
        packets = IP(dst=ip) / TCP(sport=random.randint(32768, 60999), dport=chunk, flags="S")
        answered, _ = sr(packets, timeout=timeout, retry=1, verbose=0, **options)
        seen = {}
        for sent, reply in answered:
            port = sent[TCP].dport
            if reply.haslayer(TCP):
                flags = int(reply[TCP].flags)
                if flags & 0x12 == 0x12:
                    seen[port] = PortResult(port, OPEN, reason="SYN-ACK reçu")
                elif flags & 0x04:
                    seen[port] = PortResult(port, CLOSED, reason="RST reçu")
            elif reply.haslayer(ICMP):
                seen[port] = PortResult(port, FILTERED, reason="refus ICMP")
        results += [seen.get(p) or PortResult(p, FILTERED, reason="aucune réponse") for p in chunk]
        progress(len(chunk))
    return results


def scan_ports(ip, ports, timeout=2, proto="TCP", stealth=False, interface=None, progress=_nothing):
    """Teste une liste de ports et renvoie les résultats triés."""
    if stealth and proto == "TCP":
        return syn_ports(ip, ports, timeout, interface, progress)
    probe = udp_port if proto == "UDP" else connect_port
    results = []
    pool = ThreadPoolExecutor(UDP_WORKERS if proto == "UDP" else WORKERS)
    try:
        for future in as_completed([pool.submit(probe, ip, p, timeout) for p in ports]):
            results.append(future.result())
            progress(1)
    finally:
        pool.shutdown(cancel_futures=True)
    return sorted(results, key=lambda r: r.port)


# --- Découverte ------------------------------------------------------------

def _arp_sweep(net, interface, timeout):
    """Demande à tout le réseau local « qui a cette adresse IP ? »."""
    from scapy.all import ARP, Ether, srp

    options = {"iface": interface} if interface else {}
    answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net)),
                      timeout=timeout, retry=1, verbose=0, **options)
    return {reply.psrc: reply.hwsrc for _, reply in answered}


def _icmp_sweep(net, source, timeout):
    """Envoie un ping à toutes les adresses, puis écoute les réponses.

    On passe par le système plutôt que par Scapy, qui attendrait chaque machine absente
    l'une après l'autre.
    """
    from scapy.all import ICMP, IP

    alive = set()
    ident = random.randint(1, 0xFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as sock:
        if source:
            sock.bind((source, 0))
        for _ in range(2):
            for host in net.hosts():
                try:
                    sock.sendto(bytes(ICMP(id=ident)), (str(host), 0))
                except OSError:
                    pass  # adresse injoignable : elle ne répondra pas
            limit = time.monotonic() + timeout
            while (left := limit - time.monotonic()) > 0:
                sock.settimeout(left)
                try:
                    data, (sender, _port) = sock.recvfrom(2048)
                except socket.timeout:
                    break
                except OSError:
                    continue
                reply = IP(data)
                if reply.haslayer(ICMP) and reply[ICMP].type == 0 and reply[ICMP].id == ident:
                    alive.add(sender)
    return {ip for ip in alive if ipaddress.ip_address(ip) in net}


def _tcp_alive(ip, timeout):
    """Un port ouvert OU fermé prouve que la machine existe."""
    return any(connect_port(ip, p, timeout).state in (OPEN, CLOSED) for p in PROBE_PORTS)


def _tcp_sweep(hosts, timeout, progress):
    alive = set()
    pool = ThreadPoolExecutor(WORKERS)
    try:
        futures = {pool.submit(_tcp_alive, ip, timeout): ip for ip in hosts}
        for future in as_completed(futures):
            if future.result():
                alive.add(futures[future])
            progress(1)
    finally:
        pool.shutdown(cancel_futures=True)
    return alive


def _arp_cache():
    """Adresses MAC déjà connues du système (Linux)."""
    entries = {}
    try:
        with open("/proc/net/arp", encoding="ascii") as table:
            for line in table.readlines()[1:]:
                fields = line.split()
                if fields[2] == "0x2":
                    entries[fields[0]] = fields[3]
    except (OSError, IndexError):
        pass
    return entries


def reverse_names(ips, deadline=4):
    """Noms des machines (DNS inverse), sans attendre un serveur DNS muet."""
    names = {}

    def lookup(ip):
        try:
            names[ip] = clean(socket.gethostbyaddr(ip)[0], 60)
        except OSError:
            pass

    threads = [threading.Thread(target=lookup, args=(ip,), daemon=True) for ip in ips]
    for thread in threads:
        thread.start()
    limit = time.monotonic() + deadline
    for thread in threads:
        thread.join(max(0, limit - time.monotonic()))
    return dict(names)


def discover(net, local=None, timeout=1, method="auto", interface=None, progress=_nothing):
    """Liste les machines allumées d'une plage. Renvoie (machines, méthode utilisée)."""
    hosts = [str(h) for h in net.hosts()]
    on_link = bool(local and net.subnet_of(local.network))
    admin = network.is_admin()
    # Un tunnel VPN n'a pas d'adresses MAC : ARP n'y trouverait personne.
    arp = on_link and admin and network.uses_arp(str(net.network_address + 1))
    macs, via = {}, {}

    if method == "auto" and arp:
        used = "ARP"
        macs = _arp_sweep(net, interface or local.interface, max(timeout, 2))
        via = dict.fromkeys(macs, "ARP")
        progress(len(hosts))
    else:
        used = "TCP"
        remaining = hosts
        if method in ("auto", "ICMP") and admin:
            used = "ICMP" if method == "ICMP" else "ICMP + TCP"
            via = dict.fromkeys(_icmp_sweep(net, local.ip if interface and local else None, timeout), "ICMP")
            remaining = [] if method == "ICMP" else [h for h in hosts if h not in via]
            progress(len(hosts) - len(remaining))
        via.update(dict.fromkeys(_tcp_sweep(remaining, timeout, progress), "TCP"))
        if on_link:
            # Pour nous répondre, chaque voisin a dû donner son adresse MAC au système.
            macs = {ip: mac for ip, mac in _arp_cache().items()
                    if ipaddress.ip_address(ip) in net}
            for ip in macs:
                via.setdefault(ip, "ARP")

    if local and ipaddress.ip_address(local.ip) in net:
        via[local.ip] = "local"

    names = reverse_names(via)
    found = []
    for ip in sorted(via, key=ipaddress.ip_address):
        mac = macs.get(ip, "")
        found.append(Host(
            ip=ip, hostname=names.get(ip, ""), mac=mac, vendor=network.vendor_of(mac),
            is_self=bool(local and ip == local.ip),
            is_gateway=bool(local and ip == local.gateway), via=via[ip],
        ))
    return found, used
