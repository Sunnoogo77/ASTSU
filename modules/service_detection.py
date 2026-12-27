"""Identification des services : on se connecte et on lit ce que le serveur annonce."""
from __future__ import annotations

import json
import re
import socket
import ssl

from modules.knowledge import port_info
from modules.models import clean

TLS_PORTS = {443, 465, 993, 995, 8443}
HTTP_PORTS = {80, 443, 3000, 5000, 8000, 8080, 8443, 9200}


def _exchange(ip, port, payload, timeout, tls=False, limit=8192):
    """Ouvre une connexion, envoie éventuellement un message, renvoie la réponse."""
    data = b""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            sock = raw
            if tls:
                # On observe le service, on ne lui confie aucun secret : son
                # certificat (souvent auto-signé en lab) n'est donc pas vérifié.
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(raw, server_hostname=ip)
            with sock:
                if payload:
                    sock.sendall(payload)
                while len(data) < limit:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if not payload:
                        break
    except (OSError, ValueError):
        pass
    return data


def parse_http(data):
    """Extrait d'une réponse HTTP le logiciel, le titre et la nature (site ou API)."""
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    text = body.decode("utf-8", "replace")
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    product = " / ".join(filter(None, (headers.get("server"), headers.get("x-powered-by"))))

    is_api = "json" in headers.get("content-type", "").lower()
    if not is_api and text.lstrip()[:1] in ("{", "["):
        try:
            json.loads(text)
            is_api = True
        except ValueError:
            pass
    banner = lines[0] + (f" · titre : {title.group(1)}" if title else "")
    return {"service": "API HTTP" if is_api else "HTTP", "kind": "api" if is_api else "web",
            "product": clean(product, 60), "banner": clean(banner)}


def parse_greeting(data, port):
    """Reconnaît les services qui se présentent dès la connexion."""
    text = data.decode("latin-1")
    # MySQL/MariaDB : 4 octets d'en-tête, version de protocole 10, puis la version en texte.
    if len(data) > 5 and data[4] == 0x0A:
        version = data[5:].split(b"\x00")[0].decode("latin-1")
        version = version[6:] if version.startswith("5.5.5-") else version
        name = "MariaDB" if "mariadb" in version.lower() else "MySQL"
        return {"service": name, "kind": "bdd", "product": clean(f"{name} {version}", 60),
                "banner": clean(version)}
    if len(data) > 5 and data[4] == 0xFF and port == 3306:
        return {"service": "MySQL/MariaDB", "kind": "bdd", "product": "",
                "banner": clean(data[7:].decode("latin-1"))}
    if text.startswith("SSH-"):
        return {"service": "SSH", "kind": "distance",
                "product": clean(text.split("-", 2)[-1], 60), "banner": clean(text)}
    if text.startswith("RFB "):
        return {"service": "VNC", "kind": "bureau", "product": "", "banner": clean(text)}
    if text.startswith("+OK"):
        return {"service": "POP3", "kind": "mail", "product": "", "banner": clean(text)}
    if text.startswith("* OK"):
        return {"service": "IMAP", "kind": "mail", "product": "", "banner": clean(text)}
    if text.startswith("220"):
        mail = "smtp" in text.lower() or port in (25, 465, 587)
        return {"service": "SMTP" if mail else "FTP", "kind": "mail" if mail else "fichiers",
                "product": clean(text[4:], 60), "banner": clean(text)}
    return {"banner": clean(text)}


def identify(ip, port, timeout=2):
    """Renvoie ce qu'on a appris du service, ou un dictionnaire vide s'il se tait."""
    tls = port in TLS_PORTS
    request = (f"GET / HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: ASTSU\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode()

    if port == 6379:
        reply = _exchange(ip, port, b"PING\r\n", timeout, limit=1)
        if reply[:1] in (b"+", b"-"):
            opened = reply.startswith(b"+PONG")
            return {"service": "Redis", "kind": "bdd", "product": "Redis",
                    "banner": "répond sans mot de passe" if opened else clean(reply.decode("latin-1"))}
    if port == 5432:
        # Demande officielle « acceptes-tu le chiffrement ? » : réponse S (oui) ou N (non).
        reply = _exchange(ip, port, b"\x00\x00\x00\x08\x04\xd2\x16\x2f", timeout, limit=1)
        if reply[:1] in (b"S", b"N"):
            return {"service": "PostgreSQL", "kind": "bdd", "product": "PostgreSQL",
                    "banner": "chiffrement accepté" if reply[:1] == b"S" else "chiffrement refusé"}

    if port not in HTTP_PORTS:
        greeting = _exchange(ip, port, b"", timeout, tls)
        if greeting:
            return parse_greeting(greeting, port)
        if port_info(port).name != "inconnu":
            return {}
    data = _exchange(ip, port, request, timeout, tls)
    if data.startswith(b"HTTP/"):
        info = parse_http(data)
        if tls:
            info["service"] = info["service"].replace("HTTP", "HTTPS")
        return info
    return {"banner": clean(data.decode("latin-1"))} if data else {}


def enrich(ip, result, timeout=2):
    """Complète un PortResult ouvert avec le service identifié."""
    for name, value in identify(ip, result.port, timeout).items():
        if value:
            setattr(result, name, value)
    return result
