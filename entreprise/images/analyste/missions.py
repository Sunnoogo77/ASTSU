#!/usr/bin/env python3
"""Audit guidé de NovaTech. Toutes les réponses se trouvent en scannant le réseau."""
import unicodedata

from rich.console import Console

console = Console(highlight=False)

# (question, réponses acceptées, indice, explication)
MISSIONS = [
    ("Quelle est l'adresse IP de l'imprimante ?", {"172.30.10.40"},
     "Scanne les bureaux : astsu -F 172.30.10.0/24",
     "Le port 9100 (JetDirect) et le fabricant de la carte réseau la trahissent."),
    ("Une machine n'a pas de nom. Quelle est son adresse IP ?", {"172.30.10.50"},
     "Dans le tableau des machines, cherche la ligne sans nom.",
     "Elle est absente du DNS : personne ne la suit, donc personne ne la met à jour."),
    ("Quel port d'administration dangereux cette machine laisse-t-elle ouvert ?", {"23", "telnet"},
     "astsu -sV 172.30.10.50",
     "Telnet transmet tout en clair, mot de passe compris. SSH le remplace."),
    ("Le serveur de fichiers propose un protocole ancien, en plus de Samba. Lequel ?",
     {"ftp", "21"}, "astsu -sV fichiers.novatech.lab",
     "FTP circule en clair. Ici, il accepte même les visiteurs anonymes."),
    ("L'intranet parle d'une seconde zone, invisible depuis ton premier scan. Quelle est sa plage ?",
     {"172.30.20.0/24"}, "curl http://intranet.novatech.lab",
     "Un réseau découpé en zones (segmentation) ne se voit pas en entier depuis un seul endroit."),
    ("Scanne cette zone. Quelle machine répond sans demander de mot de passe ? Donne son IP.",
     {"172.30.20.13"}, "Lance astsu -sV sur chaque base de données et lis les bannières.",
     "Redis donne ses données à quiconque atteint le port 6379."),
    ("Quelle version de MariaDB la base utilise-t-elle ? (deux premiers nombres)", {"11.4"},
     "astsu -sV db.novatech.lab",
     "La bannière donne la version : un défenseur vérifie ainsi si elle est encore maintenue."),
    ("Sur quel port un serveur expose-t-il les sauvegardes de la base ?", {"8080"},
     "astsu -sV sauvegarde.novatech.lab, puis lis le titre de la page.",
     "Protéger la base ne sert à rien si sa copie complète est en libre accès."),
]


def normalize(answer):
    """Ignore majuscules, accents et espaces."""
    text = unicodedata.normalize("NFKD", answer.lower())
    return "".join(c for c in text if not unicodedata.combining(c)).replace(" ", "")


def main():
    console.print("\n[bold red]Audit de NovaTech[/]")
    console.print("Garde cette fenêtre pour répondre, et ouvre un second terminal pour scanner.")
    console.print("Commandes : [cyan]indice[/], [cyan]passer[/], [cyan]quitter[/]\n")
    score = 0
    for number, (question, answers, clue, explanation) in enumerate(MISSIONS, 1):
        console.print(f"[bold]Mission {number}/{len(MISSIONS)}[/]  {question}")
        helped = False
        while True:
            answer = normalize(console.input("[bold red]>[/] "))
            if answer in answers:
                score += not helped
                console.print(f"[bold green]Exact.[/] {explanation}\n")
                break
            if answer == "quitter":
                return
            if answer == "passer":
                console.print(f"[bold yellow]Réponse : {sorted(answers)[0]}.[/] {explanation}\n")
                break
            if answer == "indice":
                helped = True
                console.print(clue)
            elif answer:
                console.print("Ce n'est pas ça. Essaie encore, ou tape « indice ».")
    console.print(f"Audit terminé : {score}/{len(MISSIONS)} sans indice.")
    console.print("À toi de défendre : quitte cette machine, lance [cyan]novatech.sh corriger[/], "
                  "puis scanne à nouveau et compare.\n")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        console.print()
