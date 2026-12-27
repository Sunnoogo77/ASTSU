#!/usr/bin/env python3
"""ASTSU : le scanner réseau qui explique ce qu'il fait."""
import argparse
import sys

try:
    from modules import app, network, ui
except ModuleNotFoundError as missing:
    if missing.name not in ("rich", "scapy"):
        raise
    sys.exit(f"Il manque la bibliothèque « {missing.name} ». Installe les dépendances :\n"
             "  pip install -r requirements.txt")

__version__ = "v2.0.0"

EXAMPLES = """\
exemples :
  astsu                          menu interactif
  astsu --demo                   visiter une entreprise simulée, sans rien scanner
  astsu -F                       découvrir et identifier les appareils de ton réseau
  astsu -d 172.30.50.0/24        découvrir les machines d'une plage
  astsu -sC 192.168.1.10         tester les ports courants
  astsu -sP 22,80,8000-8100 IP   tester des ports choisis
  astsu -sV -sO 192.168.1.10     identifier les services et le système
  astsu --learn ports            lire le cours sur les ports

Ne scanne que tes machines, ton lab, ou un réseau pour lequel tu as une autorisation écrite.
"""


def positive(text):
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("la valeur doit être supérieure à 0")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="astsu", description="Scanner réseau éducatif.", epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("Target", nargs="?", metavar="CIBLE",
                        help="adresse IP, nom, ou plage pour -d et -F (ex : 192.168.1.0/24)")

    scans = parser.add_argument_group("scanner")
    scans.add_argument("-F", "--full", action="store_true",
                       help="découvrir le réseau et identifier chaque appareil")
    scans.add_argument("-d", "--discover", action="store_true",
                       help="découvrir les machines du réseau")
    scans.add_argument("-sC", "--scan-common", action="store_true", help="tester les ports courants")
    scans.add_argument("-sA", "--scan-all", action="store_true",
                       help="tester tous les ports (1 à 65535)")
    scans.add_argument("-sP", "--scan-port", "--scan_port", metavar="PORTS",
                       help="tester des ports précis : 80, 22,80 ou 1-1024")
    scans.add_argument("-sV", "--scan-service", action="store_true",
                       help="identifier les services et leurs versions")
    scans.add_argument("-sO", "--scan-os", action="store_true",
                       help="deviner le système d'exploitation")

    learn = parser.add_argument_group("apprendre")
    learn.add_argument("--demo", action="store_true", help="visiter une entreprise simulée")
    learn.add_argument("--missions", action="store_true", help="auditer l'entreprise simulée")
    learn.add_argument("--learn", nargs="?", const="", metavar="COURS",
                       help="lire un cours (sans nom : liste des cours)")
    learn.add_argument("--quiz", action="store_true", help="tester ses connaissances")
    learn.add_argument("--lab", action="store_true", help="guide pour monter un lab")

    settings = parser.add_argument_group("réglages")
    settings.add_argument("-p", "--protocol", choices=["TCP", "UDP", "ICMP"], type=str.upper,
                          help="protocole à utiliser")
    settings.add_argument("-st", "--stealth", action="store_true",
                          help="scan SYN (demi-ouvert), demande les droits administrateur")
    settings.add_argument("-t", "--timeout", type=positive, default=2, metavar="SECONDES",
                          help="attente maximale par réponse (défaut : 2)")
    settings.add_argument("-i", "--interface", help="interface réseau à utiliser")
    settings.add_argument("-o", "--output", metavar="FICHIER",
                          help="enregistrer un rapport (.json ou texte)")
    settings.add_argument("-b", "--bref", action="store_true",
                          help="afficher les résultats sans les explications")
    settings.add_argument("--autorise", action="store_true",
                          help="confirmer que tu as l'autorisation de scanner une cible publique")
    settings.add_argument("-v", "--version", action="version", version=f"ASTSU {__version__}")
    return parser


def run(args, options):
    if args.lab:
        return app.show_lab()
    if args.learn is not None:
        return app.show_lesson(args.learn.lower())
    if args.quiz or args.missions:
        if not app.interactive():
            raise network.TargetError("Ce mode pose des questions : lance-le dans un terminal.")
        from modules import practice
        return practice.quiz() if args.quiz else practice.missions()

    if args.output:
        app.check_report(args.output)
    host_scan = (args.scan_common or args.scan_all or args.scan_port or args.scan_service
                 or args.scan_os)
    found = []
    if args.demo:
        found = app.run_demo(options)
    elif args.full or args.discover:
        # Avec un scan de machine, la cible désigne la machine : on découvre alors le réseau local.
        found = app.scan_network(None if host_scan else args.Target, options, full=args.full)
    elif not host_scan:
        # Une cible seule : l'analyse la plus utile pour un débutant.
        found = app.scan_host(args.Target, options, services=True, system=True)
    network_hosts = found

    if host_scan and not args.demo:
        if not args.Target:
            raise network.TargetError("Il manque la cible. Exemple : astsu -sC 192.168.1.10")
        ports = None
        if args.scan_all:
            ports = list(range(1, 65536))
        elif args.scan_port:
            ports = network.parse_ports(args.scan_port)
        found = found + app.scan_host(args.Target, options, ports, args.scan_service, args.scan_os)

    if args.output:
        app.save_report(found, args.output)
    if (args.demo or args.full or args.discover) and network_hosts and app.interactive():
        app.explore(network_hosts)


def main():
    parser = build_parser()
    args = parser.parse_args()
    options = app.Options(args.timeout, args.interface, args.protocol, args.stealth, args.bref,
                          args.autorise)
    try:
        nothing_asked = not args.Target and not any(
            (args.full, args.discover, args.scan_common, args.scan_all, args.scan_port,
             args.scan_service, args.scan_os, args.demo, args.missions, args.learn is not None,
             args.quiz, args.lab))
        if nothing_asked and not app.interactive():
            parser.print_help()
            return 1
        if not args.bref:
            ui.banner(__version__)
        app.menu(options) if nothing_asked else run(args, options)
    except network.TargetError as problem:
        ui.error(str(problem))
        return 1
    except (KeyboardInterrupt, EOFError):
        ui.info("\nArrêt demandé. À bientôt !")
        return 130
    except OSError as problem:
        ui.error(f"{problem}. Vérifie ta connexion, l'interface choisie et tes droits.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
