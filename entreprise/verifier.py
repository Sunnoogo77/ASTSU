"""Vérifie que NovaTech fonctionne et qu'ASTSU y reconnaît chaque machine.

Se lance dans la machine de l'analyste, avec « corrige » pour la version corrigée :
    docker compose exec -T analyste python3 - < verifier.py
"""
import ftplib
import imaplib
import json
import ssl
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

CORRECTED = "corrige" in sys.argv[1:]

EXPECTED = {
    "172.30.10.2": ("dns", {53}),
    "172.30.10.10": ("web", {80, 443}),
    "172.30.10.13": ("fichiers", {139, 445} if CORRECTED else {21, 139, 445}),
    "172.30.10.14": ("mail", {25, 143}),
    "172.30.10.15": ("web", {80}),
    "172.30.10.20": ("windows", {135, 445, 3389}),
    "172.30.10.21": ("mac", {7000}),
    "172.30.10.22": ("linux", {22}),
    "172.30.10.30": ("iphone", {62078}),
    "172.30.10.31": ("android", set()),
    "172.30.10.40": ("imprimante", {515, 631, 9100}),
    "172.30.10.41": ("camera", {554}),
    "172.30.10.50": None if CORRECTED else ("inconnu", {23}),
    "172.30.20.10": ("web", {80, 443}),
    "172.30.20.11": ("api", {8000}),
    "172.30.20.12": ("bdd", {3306}),
    "172.30.20.13": ("bdd", {6379}),
    "172.30.20.14": ("inconnu", set()) if CORRECTED else ("web", {8080}),
}
failures = []


def check(label, success, detail=""):
    print(f"{'ok   ' if success else 'ÉCHEC'} {label}{'' if success else f' : {detail}'}")
    if not success:
        failures.append(label)


def scan(network):
    report = f"/tmp/{network.split('/')[0]}.json"
    subprocess.run(["astsu", "-F", network, "-b", "-o", report], check=True,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    with open(report, encoding="utf-8") as content:
        return {m["ip"]: m for m in json.load(content)["machines"]}


def open_ports(machine):
    return {p["port"]: p for p in machine["ports"] if p["state"] == "ouvert"}


def get(path):
    context = ssl._create_unverified_context()
    with urllib.request.urlopen(f"https://www.novatech.lab{path}", timeout=5,
                                context=context) as reply:
        return json.load(reply)


def mail_received():
    """Un message envoyé par un employé arrive dans une boîte."""
    total = 0
    for name in ("claire", "marc", "support"):
        with imaplib.IMAP4("mail.novatech.lab", timeout=5) as box:
            box.login(name, "lab-mail")
            total += int(box.select("INBOX", readonly=True)[1][0])
    return total > 0


def ftp_listing():
    try:
        with ftplib.FTP("fichiers.novatech.lab", timeout=5) as server:
            server.login()
            return server.nlst()
    except (OSError, ftplib.Error) as problem:
        return str(problem)


def wait_for(condition, limit=150):
    """Les employés agissent au hasard : on leur laisse le temps."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if condition():
            return True
        time.sleep(3)
    return False


with ThreadPoolExecutor() as pool:
    machines = {}
    for found in pool.map(scan, ["172.30.10.0/24", "172.30.20.0/24"]):
        machines.update(found)

for ip, expected in EXPECTED.items():
    machine = machines.get(ip)
    if expected is None:
        check(f"{ip} a disparu", machine is None, "toujours présente")
        continue
    seen = (machine["category"], set(open_ports(machine))) if machine else None
    check(f"{ip} {expected[0]} {sorted(expected[1])}", seen == expected, f"obtenu {seen}")

banner = open_ports(machines["172.30.20.13"])[6379]["banner"]
check("Redis exige un mot de passe" if CORRECTED else "Redis répond sans mot de passe",
      (banner == "répond sans mot de passe") != CORRECTED, banner)
if not CORRECTED:
    listing = ftp_listing()
    check("le FTP accepte les anonymes", listing == ["LISEZMOI.txt"], listing)
check("la boutique lit la base", len(get("/api/produits")["produits"]) == 3)
check("les employés passent des commandes", wait_for(lambda: get("/api/commandes")["total"] > 0))
check("les employés s'écrivent", wait_for(mail_received))

sys.exit(f"{len(failures)} échec(s)" if failures else 0)
