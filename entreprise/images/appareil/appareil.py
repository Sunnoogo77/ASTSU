"""Simule un appareil du réseau.

PORTS    ports sur lesquels il écoute, séparés par des virgules
EMPLOYE  prénom de la personne qui l'utilise : elle consulte l'intranet, passe des commandes,
         envoie des e-mails et dépose des fichiers

Un vrai Windows ou un vrai iPhone ne tient pas dans un conteneur. On reproduit seulement ce
qu'un scanner en voit : les ports ouverts, le TTL et l'adresse MAC.
"""
import json
import os
import random
import smtplib
import socketserver
import ssl
import subprocess
import threading
import time
import urllib.request
from email.message import EmailMessage

DNS_SERVER = "172.30.10.2"
COLLEAGUES = ["claire", "marc", "support"]


class Silent(socketserver.BaseRequestHandler):
    """Accepte la connexion, écoute, et ne répond rien."""

    def handle(self):
        self.request.settimeout(10)
        try:
            while self.request.recv(1024):
                pass
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def read_intranet(_name):
    urllib.request.urlopen("http://intranet.novatech.lab/", timeout=5).read()
    return "lit l'intranet"


def place_order(name):
    # Le certificat du lab est auto-signé : on ne le vérifie pas. À ne jamais faire en vrai.
    context = ssl._create_unverified_context()
    order = json.dumps({"produit_id": random.randint(1, 3), "client": name}).encode()
    request = urllib.request.Request("https://www.novatech.lab/api/commandes", order,
                                     {"Content-Type": "application/json"})
    urllib.request.urlopen(request, timeout=5, context=context).read()
    return "passe une commande sur la boutique"


def send_mail(name):
    recipient = random.choice([c for c in COLLEAGUES if c != name])
    message = EmailMessage()
    message["From"] = f"{name}@novatech.lab"
    message["To"] = f"{recipient}@novatech.lab"
    message["Subject"] = "Point du jour"
    message.set_content("Bonjour, on se retrouve à 14 h ?")
    with smtplib.SMTP("mail.novatech.lab", timeout=5) as server:
        server.send_message(message)
    return f"écrit à {recipient}"


def drop_file(name):
    path = f"/tmp/note-{name}.txt"
    with open(path, "w", encoding="utf-8") as note:
        note.write(f"Note de {name}, {time.ctime()}\n")
    subprocess.run(["smbclient", "//fichiers.novatech.lab/commun", "-N", "-c",
                    f"put {path} note-{name}.txt"], check=True, capture_output=True, timeout=10)
    return "dépose un fichier sur le partage"


def work(name):
    """Enchaîne des actions de bureau, avec des pauses irrégulières."""
    with open("/etc/resolv.conf", "w", encoding="ascii") as config:
        config.write(f"nameserver {DNS_SERVER}\n")
    while True:
        time.sleep(random.uniform(5, 20))
        action = random.choice([read_intranet, place_order, send_mail, drop_file])
        try:
            print(f"{name} {action(name)}")
        except (OSError, smtplib.SMTPException, subprocess.SubprocessError) as problem:
            print(f"{name} : {action.__name__} a échoué ({problem})")


for port in filter(None, os.environ.get("PORTS", "").split(",")):
    threading.Thread(target=Server(("", int(port)), Silent).serve_forever, daemon=True).start()

if os.environ.get("EMPLOYE"):
    work(os.environ["EMPLOYE"])
threading.Event().wait()
