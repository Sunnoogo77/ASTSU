"""Enchaîne les étapes d'un scan et choisit quoi expliquer."""
from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from modules import (demo, device_profile, lab_guide, lessons, network, os_detection, practice,
                     scanner, service_detection, ui)
from modules.knowledge import COMMON_TCP, COMMON_UDP
from modules.models import Host
from modules.network import TargetError


@dataclass
class Options:
    timeout: float = 2
    interface: Optional[str] = None
    protocol: Optional[str] = None
    stealth: bool = False
    brief: bool = False        # résultats seuls, sans explications
    authorized: bool = False   # autorisation confirmée pour une cible publique


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


# --- Garde-fou -------------------------------------------------------------

def check_authorization(address, options):
    """Rappelle la règle ; pour une adresse publique, exige une confirmation."""
    if not network.is_public(address):
        ui.console.print("[bright_black]Rappel : ne scanne que tes machines, ton lab, ou un réseau "
                         "pour lequel tu as une autorisation.[/]\n")
        return
    if options.authorized:
        return
    ui.warn(f"{address} est une adresse publique : cette machine est sur Internet et appartient "
            "à quelqu'un. La scanner sans autorisation écrite peut être illégal.")
    if not interactive():
        raise TargetError("Scan annulé. Si tu as l'autorisation du propriétaire, ajoute --autorise.")
    if practice.normalize(practice.ask("As-tu une autorisation écrite ? (oui/non)")) not in ("oui", "o"):
        raise TargetError("Scan annulé. Pour t'exercer sans risque : astsu --demo ou astsu --lab.")


def _stealth_possible(ip, options):
    if not options.stealth:
        return False
    if options.protocol == "UDP":
        ui.warn("-st ne concerne que TCP : l'option est ignorée en UDP.")
        return False
    if not network.is_admin():
        ui.warn("Le scan SYN fabrique ses propres paquets : il faut être administrateur (sudo). "
                "Je continue avec un scan connect.")
        return False
    if network.is_local_address(ip):
        ui.warn("Le scan SYN ne fonctionne pas sur sa propre machine. Je continue avec un scan "
                "connect.")
        return False
    return True


# --- Une machine -----------------------------------------------------------

def _scan(host, ports, options, stealth, proto, label):
    with ui.progress_bar() as progress:
        task = progress.add_task(label, total=len(ports))
        host.ports = scanner.scan_ports(
            host.ip, ports, options.timeout, proto, stealth, options.interface,
            lambda count: progress.advance(task, count))


def _identify_services(host, options):
    targets = host.open_ports
    if targets and targets[0].proto == "TCP":
        with ThreadPoolExecutor(10) as pool:
            list(pool.map(lambda r: service_detection.enrich(host.ip, r, options.timeout), targets))


def scan_host(target, options, ports=None, services=False, system=False):
    """Scanne une machine et affiche les résultats avec leurs explications."""
    ip = network.resolve(target)
    ui.section(f"Analyse de {target}" + (f" ({ip})" if ip != target else ""))
    check_authorization(ip, options)

    host = Host(ip=ip, hostname="" if target == ip else target,
                is_self=network.is_local_address(ip))
    if options.protocol == "ICMP":
        return _ping(host, options)

    proto = options.protocol or "TCP"
    ports = ports or (COMMON_UDP if proto == "UDP" else COMMON_TCP)
    stealth = _stealth_possible(ip, options)
    _scan(host, ports, options, stealth, proto, f"Test des ports {proto}")
    if services:
        if proto == "UDP":
            ui.warn("La reconnaissance des services ne fonctionne qu'en TCP.")
        _identify_services(host, options)
    firewall = None
    if system:
        host.ttl = os_detection.measure_ttl(ip, options.timeout)
        firewall = os_detection.ack_filtered(ip, timeout=options.timeout)
    if services or system:
        if not host.hostname:
            host.hostname = scanner.reverse_names([ip]).get(ip, "")
    if services or system or host.open_ports:
        device_profile.classify(host)
        ui.host_sheet(host)
        ui.service_gallery(host)

    ui.port_table(host.ports, explain=not options.brief)
    if system:
        if host.ttl is None:
            ui.info("Aucune réponse au ping : pas de TTL, donc moins d'indices sur le système.")
        if firewall is not None:
            ui.info("Test ACK sur le port 80 : " + (
                "aucun RST en retour, un pare-feu filtre probablement les connexions."
                if firewall else "RST reçu, aucun pare-feu à états détecté sur ce port."))
    if not options.brief:
        method = {"UDP": "envoi d'un message UDP, puis écoute de la réponse."}.get(
            proto, "scan SYN, la poignée de main n'est jamais terminée." if stealth
            else "scan connect, une vraie connexion TCP est ouverte puis refermée.")
        ui.explain_ports(host, host.ports, method)
        ui.next_steps(_nmap_command(ip, ports, proto, stealth, services, system),
                      _suggestions(host, services, system))
    return [host]


def _ping(host, options):
    host.ttl = os_detection.measure_ttl(host.ip, options.timeout)
    if host.ttl is None:
        ui.info(f"{host.ip} ne répond pas au ping. Elle est éteinte, ou elle bloque ICMP : beaucoup "
                "de machines Windows le font par défaut.")
    else:
        ui.info(f"{host.ip} répond au ping (TTL {host.ttl}, départ probable "
                f"{os_detection.initial_ttl(host.ttl)}).")
    if not options.brief:
        ui.info("ICMP n'a pas de ports : on teste seulement si la machine est joignable.\n")
        ui.next_steps(f"nmap -sn -PE {host.ip}", [(f"astsu -sC {host.ip}", "tester ses ports")])
    return [host]


def _nmap_ports(ports):
    if ports == COMMON_TCP:
        return "-F"  # les ports courants selon Nmap : liste proche, mais pas identique
    if len(ports) == 65535:
        return "-p-"
    if ports == list(range(ports[0], ports[-1] + 1)) and len(ports) > 1:
        return f"-p {ports[0]}-{ports[-1]}"
    return "-p " + ",".join(map(str, ports))


def _nmap_command(ip, ports, proto, stealth, services, system):
    scan = "-sU" if proto == "UDP" else "-sS" if stealth else "-sT"
    extra = (" -sV" if services and proto == "TCP" else "") + (" -O" if system else "")
    return f"nmap {scan}{extra} {_nmap_ports(ports)} {ip}"


def _suggestions(host, services, system):
    steps = []
    if host.open_ports and not services:
        steps.append((f"astsu -sV {host.ip}", "identifier les logiciels derrière ces ports"))
    if not system:
        steps.append((f"astsu -sO {host.ip}", "deviner son système d'exploitation"))
    steps.append(("astsu --learn ports", "revoir le cours sur les ports"))
    return steps


# --- Un réseau -------------------------------------------------------------

def _profile(host, options):
    """Version silencieuse de l'analyse, pour traiter plusieurs machines à la fois."""
    host.ports = scanner.scan_ports(host.ip, COMMON_TCP, options.timeout)
    for result in host.open_ports:
        service_detection.enrich(host.ip, result, options.timeout)
    host.ttl = os_detection.measure_ttl(host.ip, options.timeout)


def scan_network(target, options, full=False):
    """Découvre les machines ; en mode complet, identifie aussi chacune d'elles."""
    local = network.local_network(options.interface)
    if options.interface and not local:
        raise TargetError(f"L'interface « {options.interface} » est introuvable ou n'a pas "
                          "d'adresse IPv4.")
    if target:
        net = network.parse_network(target)
    elif local:
        net = local.network
        if net.num_addresses > network.MAX_HOSTS:
            raise TargetError(f"Ton réseau ({net}) est trop grand pour être balayé d'un coup. "
                              f"Précise une plage, par exemple : astsu -d {local.ip}/24")
    else:
        raise TargetError("Aucun réseau local trouvé. Vérifie ta connexion, ou précise une plage : "
                          "astsu -d 192.168.1.0/24")

    ui.section(f"Découverte du réseau {net}")
    check_authorization(net, options)
    method = "auto"
    if options.protocol == "UDP":
        ui.warn("La découverte n'utilise pas UDP : je choisis la méthode adaptée.")
    elif options.protocol:
        method = options.protocol
    if method == "ICMP" and not network.is_admin():
        raise TargetError("La découverte ICMP demande les droits administrateur (sudo). "
                          "Sans -p ICMP, ASTSU utilise une autre méthode.")
    if options.stealth:
        ui.warn("-st s'applique au scan de ports, pas à la découverte : l'option est ignorée.")

    with ui.progress_bar() as progress:
        task = progress.add_task("Recherche des machines", total=max(1, len(list(net.hosts()))))
        hosts, used = scanner.discover(net, local, min(options.timeout, 1), method,
                                       options.interface,
                                       lambda count: progress.advance(task, count))
    if not hosts:
        ui.info("Aucune machine trouvée. Elles sont peut-être éteintes, ou un pare-feu bloque les "
                "messages de découverte.")
        return []

    if full:
        with ui.progress_bar() as progress:
            task = progress.add_task("Identification", total=len(hosts))
            pool = ThreadPoolExecutor(8)
            try:
                for _ in pool.map(lambda h: _profile(h, options), hosts):
                    progress.advance(task)
            finally:  # sur Ctrl+C, ne pas attendre les machines qui restent
                pool.shutdown(cancel_futures=True)
    for host in hosts:
        device_profile.classify(host)

    show_network(hosts, net, options, full, used)
    return hosts


def show_network(hosts, net, options, full, used=""):
    ui.network_map(hosts, net)
    ui.console.print()
    ui.host_table(hosts)
    if options.brief:
        return
    how = {
        "ARP": "ASTSU a demandé à chaque adresse « qui es-tu ? » avec ARP. Une machine ne peut pas "
               "ignorer cette question sans perdre l'accès au réseau : c'est très fiable, mais "
               "limité au réseau local.",
        "ICMP": "ASTSU a envoyé un ping à chaque adresse. Une machine peut choisir de l'ignorer.",
        "TCP": "ASTSU a frappé à quelques ports courants. Une réponse, même un refus, prouve que la "
               "machine existe. Une machine totalement silencieuse peut donc manquer.",
    }
    how["ICMP + TCP"] = how["ICMP"] + " ASTSU a donc aussi testé quelques ports TCP."
    if used:
        ui.lesson_box("Comprendre ce résultat", how[used])
    if full:
        ui.request_path(hosts)
        exposed = [f"{h.ip} ({device_profile.CATEGORIES[h.category]})" for h in hosts
                   if any(p.port == 23 or p.kind == "bdd" for p in h.open_ports)]
        if exposed:
            ui.lesson_box("L'œil du défenseur",
                          "À vérifier en premier, base de données joignable ou accès Telnet : "
                          + ", ".join(exposed) + ".")
    steps = [] if full else [("astsu -F", "identifier chaque appareil (ports, services, système)")]
    others = [h for h in hosts if not h.is_self]
    if others:
        example = max(others, key=lambda h: len(h.open_ports))
        steps.append((f"astsu -sV -sO {example.ip}", "examiner une machine en détail"))
    steps.append(("astsu --learn entreprise", "comprendre l'organisation d'un réseau d'entreprise"))
    ui.next_steps(f"nmap {'-sV -O' if full else '-sn'} {net}" if used else "", steps if used else [])


def explore(hosts):
    """Permet d'ouvrir la fiche de chaque machine après le scan."""
    while True:
        answer = practice.ask("Numéro d'une machine pour ouvrir sa fiche, Entrée pour terminer :")
        if not answer.strip():
            return
        if not answer.strip().isdigit() or not 1 <= int(answer) <= len(hosts):
            ui.info(f"Tape un nombre de 1 à {len(hosts)}.")
            continue
        host = hosts[int(answer) - 1]
        ui.host_sheet(host)
        ui.service_gallery(host)
        if host.ports:
            ui.port_table(host.ports)
            ui.explain_ports(host, host.ports, "scan connect sur les ports courants.")
        else:
            ui.info(f"Ses ports n'ont pas encore été testés : astsu -sV {host.ip}\n")


# --- Apprendre -------------------------------------------------------------

def run_demo(options):
    ui.section(f"Réseau simulé de {demo.COMPANY}")
    ui.warn("ceci est une simulation. Aucun paquet n'est envoyé, ces machines n'existent pas.\n")
    hosts = demo.build()
    show_network(hosts, demo.LOCAL.network, options, full=True)
    return hosts


def show_lesson(topic=None):
    if topic in lessons.LESSONS:
        ui.markdown(*lessons.LESSONS[topic])
        return
    if topic:
        raise TargetError(f"Cours « {topic} » inconnu. Cours disponibles : "
                          + ", ".join(lessons.LESSONS) + ".")
    ui.section("Cours disponibles")
    for name, (title, _) in lessons.LESSONS.items():
        ui.console.print(f"  [cyan]{name:<12}[/] {title}")
    ui.info("\nPour lire un cours : astsu --learn ports\n")


def show_lab():
    ui.markdown("Monter ton lab", lab_guide.GUIDE)


# --- Rapport ---------------------------------------------------------------

def check_report(path):
    """Vérifie avant le scan que le rapport pourra être écrit."""
    try:
        with open(path, "a", encoding="utf-8"):
            pass
    except OSError as problem:
        raise TargetError(f"Impossible d'écrire dans « {path} » : {problem.strerror}.") from None


def save_report(hosts, path):
    """Enregistre un rapport JSON si le fichier finit par .json, sinon du texte."""
    date = datetime.now().isoformat(timespec="seconds")
    if path.lower().endswith(".json"):
        content = json.dumps({"outil": "ASTSU", "date": date,
                              "machines": [h.to_dict() for h in hosts]},
                             ensure_ascii=False, indent=2)
    else:
        lines = [f"Rapport ASTSU du {date}", ""]
        for host in hosts:
            lines.append(f"{host.ip}  {host.hostname or '(sans nom)'}")
            if host.clues:
                lines.append(f"  Type : {device_profile.CATEGORIES[host.category]}")
            if host.os:
                lines.append(f"  Système : {host.os}")
            for p in host.ports:
                detail = "  ".join(filter(None, (p.service, p.product or p.banner)))
                lines.append(f"  {p.port}/{p.proto.lower()}  {p.state}  {detail}".rstrip())
            lines.append("")
        content = "\n".join(lines)
    with open(path, "w", encoding="utf-8") as report:
        report.write(content)
    ui.info(f"Rapport enregistré dans {path}")


# --- Menu ------------------------------------------------------------------

MENU = [
    ("Explorer mon réseau", "découvre et identifie les appareils autour de toi"),
    ("Examiner une machine", "ports, services et système d'une adresse"),
    ("Visiter une entreprise simulée", "sans envoyer un seul paquet, idéal pour débuter"),
    ("Missions", "mène ton premier audit sur l'entreprise simulée"),
    ("Cours", "réseau, ports, protocoles, défense..."),
    ("Quiz", "vérifie ce que tu as retenu"),
    ("Monter un lab", "Docker, VMware et projets existants"),
]


def menu(options):
    def network_scan():
        hosts = scan_network(None, options, full=True)
        if hosts:
            explore(hosts)

    def machine():
        target = practice.ask("Adresse IP ou nom de la machine :").strip()
        if target:
            scan_host(target, options, services=True, system=True)

    def course():
        show_lesson()
        topic = practice.normalize(practice.ask("Quel cours ?"))
        if topic:
            show_lesson(topic)

    actions = [network_scan, machine, lambda: explore(run_demo(options)), practice.missions, course,
               practice.quiz, show_lab]
    while True:
        ui.section("Que veux-tu faire ?")
        for number, (title, detail) in enumerate(MENU, 1):
            ui.console.print(f"  [bold red]{number}[/]  [bold]{title:<32}[/][bright_black]{detail}[/]")
        ui.console.print("  [bold red]0[/]  [bold]Quitter[/]\n")
        choice = practice.ask("Ton choix :").strip()
        if choice == "0":
            return
        if not choice.isdigit() or int(choice) > len(MENU):
            ui.info(f"Tape un chiffre de 0 à {len(MENU)}.")
            continue
        try:
            actions[int(choice) - 1]()
        except TargetError as problem:
            ui.error(str(problem))
