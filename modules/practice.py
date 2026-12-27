"""Missions sur l'entreprise simulée et quiz de révision."""
from __future__ import annotations

import random
import unicodedata

from rich.text import Text

from modules import demo, ui

# (question, réponses acceptées, indice, explication)
MISSIONS = [
    ("Combien de machines répondent sur le réseau de NovaTech ?", {"14"},
     "Compte les cartes, sans oublier la passerelle.",
     "Première étape de tout audit : l'inventaire. On ne protège pas ce qu'on ne connaît pas."),
    ("Quelle est l'adresse IP de la base de données ?", {"10.10.0.12"},
     "Cherche le port 3306.",
     "Le port 3306 est celui de MySQL et MariaDB. La bannière confirme : MariaDB 11.4.4."),
    ("Sur quel port l'API backend répond-elle ?", {"8000"},
     "Cherche la carte « API backend ».",
     "Le port 8000 n'annonce rien de précis : c'est la réponse en JSON qui trahit une API."),
    ("Quel TTL a mis ASTSU sur la piste de Windows pour DESKTOP-COMPTA ?", {"128"},
     "Tape le numéro de la machine pour ouvrir sa fiche.",
     "Windows démarre à 128, Linux et macOS à 64. L'écart donne le nombre de routeurs traversés."),
    ("Une machine sans nom propose un service dangereux. Quel est son port ?", {"23"},
     "Il s'agit d'un accès à distance non chiffré.",
     "Telnet transmet les mots de passe en clair. Une machine inconnue avec Telnet ouvert est la "
     "première chose à signaler."),
    ("Quel protocole proposer à la place de Telnet ?", {"ssh"},
     "Il utilise le port 22.",
     "SSH rend le même service, mais tout est chiffré."),
]

# (question, choix, position de la bonne réponse, explication)
QUIZ = [
    ("Tu es connecté au Wi-Fi de ton école. Peux-tu le scanner ?",
     ["Oui, puisque j'ai le mot de passe", "Seulement avec une autorisation écrite",
      "Oui, si le scan est furtif"], 1,
     "Avoir accès à un réseau ne donne pas le droit de le scanner."),
    ("Un port ne répond rien du tout en TCP. Quel est son état ?",
     ["Fermé", "Ouvert", "Filtré"], 2,
     "Un port fermé répond par un RST. Le silence évoque un pare-feu."),
    ("Dans quel ordre se déroule la poignée de main TCP ?",
     ["SYN, SYN-ACK, ACK", "ACK, SYN, RST", "SYN, ACK, FIN"], 0,
     "Le client propose, le serveur accepte, le client confirme."),
    ("Le port 3306 est ouvert. Que trouve-t-on probablement ?",
     ["Un site web", "Une base de données MySQL ou MariaDB", "Une imprimante"], 1,
     "C'est le port habituel de MySQL. Seule la bannière peut le confirmer."),
    ("Tu reçois un TTL de 121. Quel système est le plus probable ?",
     ["Linux", "Un routeur", "Windows"], 2,
     "121 vient sans doute de 128, après 7 routeurs traversés."),
    ("Combien de machines au maximum dans un réseau en /24 ?",
     ["24", "254", "65 535"], 1,
     "256 adresses, moins celle du réseau et celle de broadcast."),
    ("À quoi sert une DMZ ?",
     ["À isoler les serveurs visibles depuis Internet", "À accélérer le Wi-Fi",
      "À stocker les sauvegardes"], 0,
     "Si un serveur exposé est compromis, l'attaquant n'atteint pas directement le réseau interne."),
    ("Pourquoi un scan UDP donne-t-il souvent « ouvert|filtré » ?",
     ["ASTSU est en panne", "UDP n'a pas de ports",
      "UDP n'oblige pas à répondre : le silence est ambigu"], 2,
     "Sans poignée de main, un service muet et un pare-feu se ressemblent."),
]


def normalize(answer):
    """Ignore majuscules, accents et espaces."""
    text = unicodedata.normalize("NFKD", answer.strip().lower())
    return "".join(c for c in text if not unicodedata.combining(c)).replace(" ", "")


def ask(prompt):
    return ui.console.input(Text(prompt + " ", "bold red"))


def _verdict(correct, explanation):
    label, color = ("Exact.", "bold green") if correct else ("Pas tout à fait.", "bold yellow")
    ui.console.print(Text.assemble((label + " ", color), explanation))
    ui.console.print()


def missions():
    hosts = demo.build()
    ui.section(f"Missions : audite {demo.COMPANY}")
    ui.info(f"Tu es analyste sécurité chez {demo.COMPANY}, une entreprise fictive. Ton scan vient de "
            "se terminer. Réponds aux questions à l'aide de la carte.")
    ui.console.print()
    ui.network_map(hosts, demo.LOCAL.network)
    ui.console.print()
    ui.info("Commandes : indice, carte, passer, quitter, ou « m2 » pour ouvrir la fiche de la "
            "machine 2.\n")
    score = 0
    for number, (question, answers, clue, explanation) in enumerate(MISSIONS, 1):
        ui.console.print(Text(f"Mission {number}/{len(MISSIONS)}  {question}", "bold"))
        helped = False
        while True:
            answer = normalize(ask(">"))
            if answer in answers:
                score += not helped
                _verdict(True, explanation)
                break
            if answer == "quitter":
                return
            if answer == "indice":
                helped = True
                ui.info(clue)
            elif answer == "carte":
                ui.network_map(hosts, demo.LOCAL.network)
            elif answer == "passer":
                _verdict(False, f"Réponse : {', '.join(answers)}. {explanation}")
                break
            elif answer[:1] == "m" and answer[1:].isdigit() and 1 <= int(answer[1:]) <= len(hosts):
                host = hosts[int(answer[1:]) - 1]
                ui.host_sheet(host)
                ui.port_table(host.ports)
            elif answer:
                ui.info("Ce n'est pas ça. Essaie encore, ou tape « indice ».")
    ui.info(f"Audit terminé : {score}/{len(MISSIONS)} sans indice. "
            "Prochaine étape : astsu --lab pour scanner de vraies machines.")


def quiz():
    ui.section("Quiz")
    score = 0
    questions = random.sample(QUIZ, len(QUIZ))
    for number, (question, choices, good, explanation) in enumerate(questions, 1):
        ui.console.print(Text(f"{number}/{len(questions)}  {question}", "bold"))
        for index, choice in enumerate(choices, 1):
            ui.info(f"  {index}. {choice}")
        while True:
            answer = normalize(ask(">"))
            if answer == "quitter":
                return
            if answer.isdigit() and 1 <= int(answer) <= len(choices):
                break
            ui.info(f"Tape un chiffre de 1 à {len(choices)}, ou « quitter ».")
        correct = int(answer) - 1 == good
        score += correct
        _verdict(correct, explanation if correct
                 else f"La bonne réponse était : {choices[good]}. {explanation}")
    ui.info(f"Score : {score}/{len(questions)}. Pour réviser : astsu --learn")
