"""Entreprise fictive : permet d'apprendre sans envoyer un seul paquet."""
import ipaddress

from modules.device_profile import classify
from modules.models import CLOSED, FILTERED, OPEN, Host, PortResult
from modules.network import LocalNetwork, vendor_of

COMPANY = "NovaTech"
LOCAL = LocalNetwork("10.10.0.100", ipaddress.ip_network("10.10.0.0/24"), "10.10.0.1", "simulation")


def _open(port, service, product="", banner="", kind=""):
    return PortResult(port, OPEN, "TCP", "SYN-ACK reçu", service, product, banner, kind)


def _closed(*ports):
    return [PortResult(p, CLOSED, "TCP", "RST reçu") for p in ports]


def build():
    """Construit le réseau de NovaTech ; les déductions passent par le vrai moteur."""
    hosts = [
        Host("10.10.0.1", "gateway.novatech.lab", "4c:5e:0c:10:00:01", "MikroTik", 255,
             is_gateway=True, ports=[_open(53, "DNS"), _open(443, "HTTPS", kind="infra"),
                                     PortResult(23, FILTERED, reason="aucune réponse")]),
        Host("10.10.0.10", "www.novatech.lab", "52:54:00:10:00:10", "", 64, ports=[
            _open(80, "HTTP", "nginx/1.27.3", "HTTP/1.1 301 Moved Permanently", "web"),
            _open(443, "HTTPS", "nginx/1.27.3", "HTTP/1.1 200 OK · titre : NovaTech, la boutique",
                  "web")] + _closed(22, 3306)),
        Host("10.10.0.11", "api.novatech.lab", "52:54:00:10:00:11", "", 64, ports=[
            _open(8000, "API HTTP", "uvicorn", "HTTP/1.1 200 OK", "api")] + _closed(80, 443)),
        Host("10.10.0.12", "db.novatech.lab", "52:54:00:10:00:12", "", 64, ports=[
            _open(22, "SSH", "OpenSSH_9.6p1 Ubuntu-3ubuntu13", "SSH-2.0-OpenSSH_9.6p1", "distance"),
            _open(3306, "MariaDB", "MariaDB 11.4.4", "11.4.4-MariaDB", "bdd")] + _closed(80, 443)),
        Host("10.10.0.13", "fichiers.novatech.lab", "00:11:32:10:00:13", "Synology", 64, ports=[
            _open(139, "NetBIOS", kind="partage"), _open(445, "SMB", kind="partage")]),
        Host("10.10.0.14", "mail.novatech.lab", "52:54:00:10:00:14", "", 64, ports=[
            _open(25, "SMTP", "ESMTP Postfix", "220 mail.novatech.lab ESMTP Postfix", "mail"),
            _open(993, "IMAPS", kind="mail")]),
        Host("10.10.0.20", "DESKTOP-COMPTA", "b0:83:fe:10:00:20", "Dell", 128, ports=[
            _open(135, "MSRPC", kind="windows"), _open(445, "SMB", kind="partage"),
            _open(3389, "RDP", kind="bureau")] + _closed(80, 443)),
        Host("10.10.0.21", "MacBook-Design", "3c:22:fb:10:00:21", "Apple", 64, ports=[
            _open(7000, "AirPlay", kind="apple")] + _closed(22, 80)),
        Host("10.10.0.22", "dev-linux", "b0:83:fe:10:00:22", "Dell", 64, ports=[
            _open(22, "SSH", "OpenSSH_9.2p1 Debian-2", "SSH-2.0-OpenSSH_9.2p1", "distance")]
            + _closed(80, 443)),
        Host("10.10.0.30", "iPhone-direction", "a6:1b:2c:10:00:30", "", 64, ports=[
            _open(62078, "iPhone Sync", kind="mobile")]),
        Host("10.10.0.31", "Pixel-8", "da:7f:01:10:00:31", "", 64, ports=_closed(22, 80, 443)),
        Host("10.10.0.40", "imprimante-accueil", "00:26:ab:10:00:40", "Epson", 64, ports=[
            _open(631, "IPP", kind="impression"), _open(9100, "JetDirect", kind="impression")]),
        Host("10.10.0.41", "camera-entrepot", "44:19:b6:10:00:41", "Hikvision", 64, ports=[
            _open(554, "RTSP", kind="camera")]),
        Host("10.10.0.50", "", "52:54:00:10:00:50", "", 64, ports=[
            _open(23, "Telnet", "", "login:", "distance")] + _closed(22, 80)),
    ]
    for host in hosts:
        host.via = "simulation"
        host.vendor = host.vendor or vendor_of(host.mac)
        host.ports.sort(key=lambda p: p.port)
        classify(host)
    return hosts
