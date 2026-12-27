#!/usr/bin/env bash
# Publie les images de NovaTech sur Docker Hub, pour PC (amd64) et Mac récents ou Raspberry Pi (arm64).
# À lancer après « docker login », avec NOVATECH_COMPTE=ton-compte.
set -euo pipefail

: "${NOVATECH_COMPTE:?indique ton compte Docker Hub, par exemple : NOVATECH_COMPTE=moncompte ./publier.sh}"
export NOVATECH_COMPTE
cd "$(dirname "${BASH_SOURCE[0]}")"

# On reconstruit tout avec les derniers correctifs, et rien ne part si le contrôle échoue.
docker compose -f docker-compose.yml build --pull --no-cache
./controler.sh

# Un seul service par image : poste-design, iphone, camera... réutilisent celle de poste-compta.
# L'image de l'analyste lit le code d'ASTSU dans le dossier parent, d'où --allow.
docker buildx bake -f docker-compose.yml --push --allow=fs.read=.. \
    --set '*.platform=linux/amd64,linux/arm64' \
    dns www fichiers mail intranet poste-compta poste-dev api db cache sauvegarde analyste
