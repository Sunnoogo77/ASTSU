"""Indices sur le système d'exploitation : TTL et réaction à un ACK inattendu."""
from __future__ import annotations

import platform
import re
import shutil
import subprocess

from modules import network

# Chaque système choisit une valeur de départ ; chaque routeur traversé enlève 1.
INITIAL_TTL = {64: "Linux, macOS, Android ou iOS", 128: "Windows", 255: "équipement réseau"}


def initial_ttl(ttl):
    """Retrouve la valeur de départ la plus probable : 57 vient de 64, 120 vient de 128."""
    return next(start for start in INITIAL_TTL if ttl <= start)


def hops(ttl):
    return initial_ttl(ttl) - ttl


def measure_ttl(ip, timeout=2):
    """Envoie un ping et lit le TTL de la réponse (None si la machine se tait)."""
    if network.is_admin() and not network.is_local_address(ip):
        from scapy.all import ICMP, IP, sr1
        reply = sr1(IP(dst=ip) / ICMP(), timeout=timeout, retry=1, verbose=0)
        if reply is not None and reply.haslayer(ICMP) and reply[ICMP].type == 0:
            return reply[IP].ttl
        return None
    if not shutil.which("ping"):
        return None
    system = platform.system()
    wait = {"Windows": ["-n", "1", "-w", str(int(timeout * 1000))],
            "Darwin": ["-c", "1", "-t", str(int(timeout))]}.get(
                system, ["-c", "1", "-W", str(max(1, int(timeout)))])
    try:
        output = subprocess.run(["ping", *wait, ip], capture_output=True, text=True,
                                errors="replace", timeout=timeout + 3).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(r"ttl[=:](\d+)", output, re.I)
    return int(match.group(1)) if match else None


def ack_filtered(ip, port=80, timeout=2):
    """Un ACK hors connexion devrait provoquer un RST. Le silence trahit un pare-feu.

    Renvoie None quand le test est impossible (droits insuffisants, machine locale).
    """
    if not network.is_admin() or network.is_local_address(ip):
        return None
    from scapy.all import IP, TCP, RandShort, sr1
    reply = sr1(IP(dst=ip) / TCP(sport=RandShort(), dport=port, flags="A"),
                timeout=timeout, retry=1, verbose=0)
    return reply is None or not reply.haslayer(TCP)
