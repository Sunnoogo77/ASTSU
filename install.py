#!/usr/bin/env python3
"""Installe ASTSU et ses dépendances dans un environnement Python isolé."""
import os
import platform
import shutil
import subprocess
import sys

SOURCE = os.path.dirname(os.path.abspath(__file__))
FILES = ("astsu.py", "requirements.txt", "LICENSE", "README.md")

# système : (dossier d'installation, commande créée)
LOCATIONS = {
    "Linux": ("/usr/share/astsu", "/usr/bin/astsu"),
    "Darwin": ("/usr/local/share/astsu", "/usr/local/bin/astsu"),
    "Windows": ("C:\\astsu", "C:\\Windows\\System32\\astsu.bat"),
}


def install(folder, command, windows):
    os.makedirs(folder, exist_ok=True)
    if os.path.realpath(folder) != os.path.realpath(SOURCE):
        for name in FILES:
            shutil.copy2(os.path.join(SOURCE, name), folder)
        for name in ("modules", "lab"):
            shutil.copytree(os.path.join(SOURCE, name), os.path.join(folder, name),
                            dirs_exist_ok=True)

    print("Installation des dépendances...")
    venv = os.path.join(folder, ".venv")
    subprocess.run([sys.executable, "-m", "venv", venv], check=True)
    python = os.path.join(venv, "Scripts", "python.exe") if windows else os.path.join(venv, "bin", "python")
    subprocess.run([python, "-m", "pip", "install", "--quiet", "-r",
                    os.path.join(folder, "requirements.txt")], check=True)

    # Les anciennes versions créaient un lien : on le retire pour ne pas écrire à travers.
    if os.path.islink(command):
        os.remove(command)
    script = os.path.join(folder, "astsu.py")
    with open(command, "w", encoding="utf-8") as launcher:
        if windows:
            launcher.write(f'@echo off\n"{python}" "{script}" %*\n')
        else:
            launcher.write(f'#!/bin/sh\nexec "{python}" "{script}" "$@"\n')
    if not windows:
        os.chmod(command, 0o755)


def main():
    if sys.version_info < (3, 9):
        sys.exit("ASTSU demande Python 3.9 ou plus récent.")
    system = platform.system()
    if system not in LOCATIONS:
        sys.exit(f"Système non pris en charge : {system}. Utilise Docker (voir README.md).")
    try:
        install(*LOCATIONS[system], windows=system == "Windows")
    except PermissionError as error:
        sys.exit(f"Droits insuffisants ({error.filename}). Relance avec sudo, ou dans un terminal "
                 "administrateur sous Windows.")
    except subprocess.CalledProcessError:
        sys.exit("L'installation des dépendances a échoué. Sous Debian et Ubuntu, installe d'abord : "
                 "sudo apt install python3-venv")
    print("ASTSU est installé. Lance : astsu")
    if system == "Windows":
        print("Pour les scans avancés (-st, découverte ARP), installe aussi Npcap : https://npcap.com")


if __name__ == "__main__":
    main()
