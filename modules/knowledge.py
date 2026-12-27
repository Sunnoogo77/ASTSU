"""Base de connaissances : ce qu'ASTSU sait expliquer sur les ports."""
from collections import namedtuple

from modules.models import CLOSED, FILTERED, OPEN, OPEN_FILTERED

PortInfo = namedtuple("PortInfo", "name kind role advice")

TCP_PORTS = {
    21: PortInfo("FTP", "fichiers", "Transfert de fichiers",
                 "FTP envoie le mot de passe en clair. Préférer SFTP ou FTPS."),
    22: PortInfo("SSH", "distance", "Administration à distance chiffrée",
                 "Préférer les clés aux mots de passe et limiter les adresses autorisées."),
    23: PortInfo("Telnet", "distance", "Administration à distance NON chiffrée",
                 "Tout circule en clair, mot de passe compris. À remplacer par SSH."),
    25: PortInfo("SMTP", "mail", "Envoi d'e-mails entre serveurs",
                 "Vérifier que le serveur ne relaie pas les e-mails de n'importe qui."),
    53: PortInfo("DNS", "infra", "Traduit les noms de domaine en adresses IP", ""),
    80: PortInfo("HTTP", "web", "Site web non chiffré",
                 "Rediriger vers HTTPS pour protéger les échanges."),
    110: PortInfo("POP3", "mail", "Relève d'e-mails non chiffrée",
                  "Préférer POP3S (995) ou IMAPS (993)."),
    135: PortInfo("MSRPC", "windows", "Communication interne de Windows",
                  "Ne doit jamais être visible depuis Internet."),
    139: PortInfo("NetBIOS", "partage", "Ancien partage de fichiers Windows",
                  "Protocole ancien : à désactiver si rien ne l'utilise."),
    143: PortInfo("IMAP", "mail", "Consultation d'e-mails",
                  "Préférer IMAPS (993), qui est chiffré."),
    443: PortInfo("HTTPS", "web", "Site web chiffré", ""),
    445: PortInfo("SMB", "partage", "Partage de fichiers Windows ou Samba",
                  "Cible classique des rançongiciels : à garder à jour et à limiter au réseau interne."),
    515: PortInfo("LPD", "impression", "File d'impression", ""),
    548: PortInfo("AFP", "apple", "Partage de fichiers Apple", ""),
    554: PortInfo("RTSP", "camera", "Flux vidéo (caméra IP)",
                  "Changer le mot de passe d'usine et isoler les caméras dans leur propre réseau."),
    587: PortInfo("SMTP (envoi)", "mail", "Envoi d'e-mails par les utilisateurs", ""),
    631: PortInfo("IPP", "impression", "Impression réseau", ""),
    993: PortInfo("IMAPS", "mail", "Consultation d'e-mails chiffrée", ""),
    995: PortInfo("POP3S", "mail", "Relève d'e-mails chiffrée", ""),
    1433: PortInfo("SQL Server", "bdd", "Base de données Microsoft",
                   "Seul le serveur applicatif devrait pouvoir s'y connecter."),
    1521: PortInfo("Oracle", "bdd", "Base de données Oracle",
                   "Seul le serveur applicatif devrait pouvoir s'y connecter."),
    1883: PortInfo("MQTT", "iot", "Messagerie des objets connectés",
                   "Activer l'authentification et le chiffrement."),
    2121: PortInfo("FTP (alternatif)", "fichiers", "Transfert de fichiers sur un port non standard",
                   "Changer de port ne sécurise pas FTP : le trafic reste en clair."),
    3000: PortInfo("HTTP (dev)", "web", "Application web, souvent Node.js ou Grafana",
                   "Un serveur de développement ne devrait pas être exposé."),
    3306: PortInfo("MySQL/MariaDB", "bdd", "Base de données",
                   "Seul le serveur applicatif devrait pouvoir s'y connecter."),
    3389: PortInfo("RDP", "bureau", "Bureau à distance Windows",
                   "À placer derrière un VPN, jamais directement sur Internet."),
    5000: PortInfo("HTTP (app)", "web", "Application web, souvent Flask (AirPlay sur Mac)", ""),
    5432: PortInfo("PostgreSQL", "bdd", "Base de données",
                   "Seul le serveur applicatif devrait pouvoir s'y connecter."),
    5900: PortInfo("VNC", "bureau", "Partage d'écran à distance",
                   "Souvent mal protégé : à placer derrière un VPN."),
    6379: PortInfo("Redis", "bdd", "Base de données en mémoire (cache)",
                   "Sans mot de passe, toute machine du réseau peut lire les données."),
    7000: PortInfo("AirPlay", "apple", "Diffusion audio et vidéo Apple", ""),
    8000: PortInfo("HTTP (app)", "web", "Application web ou API", ""),
    8080: PortInfo("HTTP (alternatif)", "web", "Application web, proxy ou interface d'administration",
                   "Vérifier qu'il ne s'agit pas d'une console d'administration oubliée."),
    8443: PortInfo("HTTPS (alternatif)", "web", "Application web chiffrée", ""),
    9100: PortInfo("JetDirect", "impression", "Impression directe",
                   "N'importe qui sur le réseau peut imprimer : limiter l'accès."),
    9200: PortInfo("Elasticsearch", "bdd", "Moteur de recherche et base de documents",
                   "Activer l'authentification : ces bases sont souvent laissées ouvertes."),
    14147: PortInfo("FileZilla Server", "fichiers", "Administration d'un serveur FTP",
                    "L'administration ne devrait être accessible qu'en local."),
    27017: PortInfo("MongoDB", "bdd", "Base de données de documents",
                    "Activer l'authentification et limiter l'accès au serveur applicatif."),
    62078: PortInfo("iPhone Sync", "mobile", "Synchronisation d'un iPhone ou iPad", ""),
}

UDP_PORTS = {
    53: PortInfo("DNS", "infra", "Traduit les noms de domaine en adresses IP", ""),
    67: PortInfo("DHCP", "infra", "Distribue les adresses IP aux machines", ""),
    69: PortInfo("TFTP", "fichiers", "Transfert de fichiers minimal, sans mot de passe",
                 "Aucune authentification : à désactiver si inutile."),
    123: PortInfo("NTP", "infra", "Synchronise l'heure", ""),
    137: PortInfo("NetBIOS", "partage", "Noms de machines Windows", ""),
    161: PortInfo("SNMP", "infra", "Supervision des équipements",
                  "Les versions 1 et 2c circulent en clair : préférer SNMPv3."),
    500: PortInfo("IKE", "infra", "Mise en place d'un VPN IPsec", ""),
    514: PortInfo("Syslog", "infra", "Centralisation des journaux", ""),
    1900: PortInfo("SSDP", "iot", "Découverte d'appareils (UPnP)",
                   "À bloquer vers Internet."),
    5353: PortInfo("mDNS", "infra", "Découverte locale (Bonjour)", ""),
}

COMMON_TCP = sorted(TCP_PORTS)
COMMON_UDP = sorted(UDP_PORTS)

STATE_HELP = {
    OPEN: "Un programme écoute et accepte les connexions : quelqu'un a répondu à la porte.",
    CLOSED: "La machine répond « il n'y a personne ici » : elle est allumée, mais aucun programme n'écoute.",
    FILTERED: "Aucune réponse, ou un refus du réseau : un pare-feu bloque probablement le message.",
    OPEN_FILTERED: "Silence en UDP : soit le service a ignoré le message, soit un pare-feu l'a bloqué. "
                   "Impossible de trancher.",
}


def port_info(port, proto="TCP"):
    table = UDP_PORTS if proto == "UDP" else TCP_PORTS
    return table.get(port, PortInfo("inconnu", "", "Port sans usage standard connu d'ASTSU", ""))
