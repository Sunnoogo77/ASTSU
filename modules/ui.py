"""Affichage dans le terminal. Tout ce que voit l'étudiant passe par ici."""
from __future__ import annotations

import sys
from collections import Counter

from rich.align import Align
from rich.box import HEAVY, ROUNDED, SIMPLE_HEAD
from rich.columns import Columns
from rich.console import Console, Group
from rich.markdown import Markdown
from rich.padding import Padding
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn
from rich.table import Table
from rich.text import Text

from modules import illustrations, os_detection
from modules.device_profile import CATEGORIES, service_categories
from modules.knowledge import STATE_HELP, port_info
from modules.models import CLOSED, FILTERED, OPEN, OPEN_FILTERED
from modules.network import is_random_mac

# Les consoles Windows anciennes ne sont pas en UTF-8 : sans cela, un accent ferait planter.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

console = Console(highlight=False)

LOGO = r"""
 █████╗ ███████╗████████╗███████╗██╗   ██╗
██╔══██╗██╔════╝╚══██╔══╝██╔════╝██║   ██║
███████║███████╗   ██║   ███████╗██║   ██║
██╔══██║╚════██║   ██║   ╚════██║██║   ██║
██║  ██║███████║   ██║   ███████║╚██████╔╝
╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝ """.strip("\n")

# Chaque état a un symbole en plus de sa couleur, pour rester lisible sans couleurs.
STATES = {OPEN: ("●", "bold green"), CLOSED: ("○", "bright_black"),
          FILTERED: ("■", "yellow"), OPEN_FILTERED: ("?", "yellow")}


def banner(version):
    console.print()
    console.print(Text(LOGO, "bold red"))
    console.print(Text.assemble(("Le scanner réseau qui explique ce qu'il fait", "bold"),
                                (f"   {version}", "bright_black")))
    console.print("[bright_black]Par Sunnoogo77 · inspiré d'ASTSU de ReddyyZ[/]\n")


def info(text):
    console.print(Text(text))


def error(text):
    console.print(Text.assemble(("Erreur  ", "bold red"), text))


def warn(text):
    console.print(Text.assemble(("Attention  ", "bold yellow"), text))


def section(title):
    console.print()
    console.rule(Text(title, "bold"), align="left", style="red")
    console.print()


def lesson_box(title, body):
    """Encadré pédagogique, reconnaissable à sa couleur."""
    console.print(Panel(body, title=Text(title, "bold cyan"), title_align="left",
                        border_style="cyan", box=ROUNDED, padding=(1, 2)))


def progress_bar():
    return Progress(TextColumn("{task.description}"), BarColumn(complete_style="red"),
                    TextColumn("{task.completed:.0f}/{task.total:.0f}"), TimeRemainingColumn(),
                    console=console, transient=True)


# --- Réseau ----------------------------------------------------------------

def _tag(host):
    return " (toi)" if host.is_self else " (passerelle)" if host.is_gateway else ""


def _short_name(host):
    return host.hostname.split(".")[0] or "sans nom"


def device_card(host, number=None):
    """Petite carte dessinée d'un appareil."""
    color = illustrations.COLORS[host.category]
    ports = ", ".join(str(p.port) for p in host.open_ports[:5]) or "aucun vu"
    if len(host.open_ports) > 5:
        ports += "…"
    body = Group(
        Align.center(Text(illustrations.art(host.category), color)),
        Text(),
        Text(CATEGORIES[host.category], "bold " + color, justify="center"),
        Text(_short_name(host), justify="center", overflow="ellipsis", no_wrap=True),
        Text(f"{host.ip}{_tag(host)}", "bright_black", justify="center"),
        Text(f"ports : {ports}", "green" if host.open_ports else "bright_black", justify="center",
             overflow="ellipsis", no_wrap=True),
    )
    return Panel(body, width=29, border_style=color, box=ROUNDED,
                 title=None if number is None else Text(f" {number} ", "bold reverse"),
                 title_align="left")


def network_map(hosts, network):
    """Dessine le réseau : passerelle en haut, puis les machines reliées au même réseau."""
    numbered = list(enumerate(hosts, 1))
    gateway = next(((n, h) for n, h in numbered if h.is_gateway), None)
    if gateway:
        console.print(Align.center(Text("( autres réseaux, Internet )", "bright_black")))
        console.print(Align.center(Text("│", "red")))
        console.print(Align.center(device_card(gateway[1], gateway[0])))
        console.print(Align.center(Text("│", "red")))
    label = Text(f" réseau {network} ", "bold red")
    console.rule(label, characters="═", style="red")
    cards = [device_card(h, n) for n, h in numbered if not h.is_gateway]
    if cards:
        console.print(Align.center(Columns(cards, padding=(0, 1))))


def host_table(hosts):
    table = Table(box=SIMPLE_HEAD, header_style="bold", pad_edge=False)
    wide = console.width >= 110  # sur un petit terminal, le fabricant reste dans la fiche
    names = ["N°", "Adresse IP", "Nom", "Type d'appareil", "Ports ouverts"]
    if wide:
        names.insert(3, "Fabricant")
    for name in names:
        table.add_column(name, justify="right" if name == "N°" else "left")
    for number, host in enumerate(hosts, 1):
        vendor = host.vendor or ("MAC aléatoire" if host.mac and is_random_mac(host.mac) else "-")
        row = [str(number), Text(host.ip + _tag(host)), Text(_short_name(host)),
               Text(CATEGORIES[host.category], illustrations.COLORS[host.category]),
               ", ".join(str(p.port) for p in host.open_ports) or "-"]
        if wide:
            row.insert(3, Text(vendor))
        table.add_row(*row)
    console.print(table)


# --- Machine ---------------------------------------------------------------

def host_sheet(host):
    """Fiche détaillée : dessin, identité et indices qui ont mené à la conclusion."""
    color = illustrations.COLORS[host.category]
    facts = Table.grid(padding=(0, 2))
    facts.add_column(style="bright_black")
    facts.add_column()
    facts.add_row("Adresse IP", Text(host.ip + _tag(host)))
    if host.hostname:
        facts.add_row("Nom", Text(host.hostname))
    if host.mac:
        origin = host.vendor or ("adresse aléatoire" if is_random_mac(host.mac)
                                 else "fabricant inconnu")
        facts.add_row("Adresse MAC", Text(f"{host.mac} ({origin})"))
    if host.ttl:
        crossed = os_detection.hops(host.ttl)
        start = os_detection.initial_ttl(host.ttl)
        path = "même réseau" if crossed == 0 else f"{crossed} routeur(s) traversé(s)"
        facts.add_row("TTL reçu", Text(f"{host.ttl} (départ probable {start}, {path})"))
    if host.os:
        facts.add_row("Système", Text(host.os))
    if host.confidence:
        facts.add_row("Confiance", Text(host.confidence))

    grid = Table.grid(padding=(0, 4))
    grid.add_row(Text(illustrations.art(host.category), color), facts)
    parts = [grid, Text(), Text("Pourquoi cette conclusion ?", "bold")]
    parts += [Text(f"  • {clue}") for clue in host.clues]
    console.print(Panel(Group(*parts), title=Text(CATEGORIES[host.category], "bold " + color),
                        title_align="left", border_style=color, box=HEAVY, padding=(1, 2)))


def service_gallery(host):
    """Dessine les différents services d'une machine qui en propose plusieurs."""
    offered = service_categories(host)
    if len(offered) < 2:
        return
    console.print(Text("Cette machine joue plusieurs rôles :", "bold"))
    cards = []
    for category, ports in offered.items():
        color = illustrations.COLORS[category]
        label = f"port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}"
        cards.append(Panel(Group(Align.center(Text(illustrations.art(category), color)), Text(),
                                 Text(CATEGORIES[category], "bold " + color, justify="center"),
                                 Text(label, "green", justify="center")),
                           width=26, border_style=color, box=ROUNDED))
    console.print(Columns(cards, padding=(0, 1)))
    console.print()


def request_path(hosts):
    """Illustre le trajet habituel d'une requête quand ses étapes existent sur le réseau."""
    stages = [(c, [h.ip for h in hosts if h.category == c]) for c in ("web", "api", "bdd")]
    stages = [(c, ips) for c, ips in stages if ips]
    if len(stages) < 2:
        return
    path = Table.grid(padding=(0, 1))
    cells = [Align.center(Text("\n\nvisiteur"))]
    for category, ips in stages:
        color = illustrations.COLORS[category]
        shown = ", ".join(ips[:1]) + (f" (+{len(ips) - 1})" if len(ips) > 1 else "")
        cells += [Text("\n\n──>", "red"),
                  Group(Align.center(Text(illustrations.art(category), color)),
                        Text(CATEGORIES[category], "bold " + color, justify="center"),
                        Text(shown, "bright_black", justify="center"))]
    path.add_row(*cells)
    lesson_box("Comment ces machines travaillent ensemble", Group(
        path, Text(),
        Text("C'est l'organisation la plus courante d'une application. Un scan montre qui écoute, "
             "pas qui parle à qui : ce trajet reste une hypothèse à vérifier.")))


def port_table(results, explain=True):
    """Tableau des ports. Les ports fermés sont résumés quand ils sont nombreux."""
    counts = Counter(r.state for r in results)
    shown = [r for r in results if r.state in (OPEN, OPEN_FILTERED)]
    if len(results) <= 12:
        shown = results
    if len(shown) > 40:
        shown = [r for r in results if r.state == OPEN]

    if shown:
        table = Table(box=SIMPLE_HEAD, header_style="bold", pad_edge=False)
        table.add_column("Port", justify="right", no_wrap=True)
        table.add_column("État", no_wrap=True)
        table.add_column("Service")
        table.add_column("À quoi ça sert" if explain else "Réponse reçue")
        if any(r.product or r.banner for r in shown):
            table.add_column("Ce que le service annonce")
        for result in shown:
            symbol, style = STATES[result.state]
            known = port_info(result.port, result.proto)
            row = [f"{result.port}/{result.proto.lower()}", Text(f"{symbol} {result.state}", style),
                   Text(result.service or known.name),
                   Text(known.role if explain else result.reason)]
            if len(table.columns) == 5:
                row.append(Text(result.product or result.banner or "-"))
            table.add_row(*row)
        console.print(table)

    names = {OPEN: "ouvert(s)", CLOSED: "fermé(s)", FILTERED: "filtré(s)",
             OPEN_FILTERED: "ouvert(s)|filtré(s)"}
    summary = Text(f"{len(results)} port(s) testé(s) : ")
    summary.append_text(Text(", ").join(
        Text(f"{STATES[s][0]} {counts[s]} {names[s]}", STATES[s][1]) for s in STATES if counts[s]))
    console.print(summary)
    console.print()


def explain_ports(host, results, method):
    """Explique les états observés, uniquement ceux qui sont réellement apparus."""
    states = {r.state for r in results}
    body = [Text.assemble(("Méthode : ", "bold"), method), Text()]
    for state, (symbol, style) in STATES.items():
        if state in states:
            body.append(Text.assemble((f"{symbol} {state} : ", style), STATE_HELP[state]))
    if states == {FILTERED}:
        body += [Text(), Text("Tout est filtré : la machine est éteinte, l'adresse est libre, ou un "
                              "pare-feu bloque tout. De l'extérieur, ces cas se ressemblent.")]
    elif states == {CLOSED}:
        body += [Text(), Text("Tout est fermé : la machine est bien allumée, puisqu'elle répond, "
                              "mais elle n'offre aucun service sur ces ports.")]
    lesson_box("Comprendre ce résultat", Group(*body))

    advice = [(r, port_info(r.port, r.proto).advice) for r in host.open_ports]
    advice = [(r, text) for r, text in advice if text]
    if advice:
        lines = Table.grid(padding=(0, 2))
        for result, text in advice:
            lines.add_row(Text(f"{result.port} {result.service or port_info(result.port).name}",
                               "bold"), Text(text))
        lesson_box("L'œil du défenseur", lines)


def next_steps(nmap, steps):
    lines = [Text.assemble(("Équivalent Nmap : ", "bold"), (nmap, "cyan"))] if nmap else []
    if steps:
        lines.append(Text("Pour continuer :", "bold"))
        lines += [Text.assemble("  ", (command, "cyan"), f"  {why}") for command, why in steps]
    console.print(Group(*lines))
    console.print()


def markdown(title, text):
    section(title)
    console.print(Padding(Markdown(text.strip()), (0, 2)), width=min(console.width, 96))
    console.print()
