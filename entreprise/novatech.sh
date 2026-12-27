#!/usr/bin/env bash
# NovaTech : une entreprise simulée avec Docker, à auditer avec ASTSU.
set -euo pipefail

# Compte Docker Hub où prendre les images. « local » : elles sont construites sur cette machine.
export NOVATECH_COMPTE="${NOVATECH_COMPTE:-ubuntuvir07}"
if [ "$NOVATECH_COMPTE" = local ]; then
    NOVATECH_COMPTE=""
fi
export NOVATECH_CORRIGE=0
SOURCE="https://raw.githubusercontent.com/Sunnoogo77/ASTSU/main/entreprise"

aide() {
    cat <<'TEXTE'
Usage : ./novatech.sh COMMANDE

  demarrer        lance l'entreprise, avec ses erreurs de sécurité
  analyste        ouvre un terminal sur ta machine d'analyste
  missions        lance l'audit guidé
  journal [NOM]   affiche l'activité des machines en direct (Ctrl+C pour sortir)
  etat            liste les machines
  corriger        corrige les erreurs, pour comparer avant et après
  arreter         éteint les machines, sans rien perdre
  supprimer       supprime les machines et leurs données
TEXTE
}

erreur() {
    echo "Erreur : $*" >&2
    exit 1
}

compose() {
    docker compose -f docker-compose.yml "$@"
}

preparer() {
    command -v docker >/dev/null || erreur "Docker est introuvable. Installe-le : https://docs.docker.com/get-started/get-docker/"
    docker compose version >/dev/null 2>&1 || erreur "Docker Compose est introuvable. Il est inclus dans Docker Desktop."
    docker info >/dev/null 2>&1 || erreur "Docker ne répond pas. Démarre-le, ou vérifie que tu as le droit de l'utiliser."
    if [ ! -f docker-compose.yml ]; then
        [ -n "$NOVATECH_COMPTE" ] || erreur "pour construire les images toi-même, clone le dépôt ASTSU et lance ce script depuis le dossier entreprise."
        curl -fsSL "$SOURCE/docker-compose.yml" -o docker-compose.yml
    fi
}

demarrer() {
    echo "Démarrage de NovaTech. La première fois, compte plusieurs minutes de téléchargement."
    if [ -n "$NOVATECH_COMPTE" ]; then
        compose pull --quiet
        compose up -d --no-build --wait
    else
        compose up -d --build --wait
    fi
    echo
    echo "NovaTech est en ligne. Prends ton poste : ./novatech.sh analyste"
}

corriger() {
    export NOVATECH_CORRIGE=1
    compose up -d --no-build --wait
    compose stop oubliee
    echo
    echo "Erreurs corrigées. Relance tes scans et compare. Pour revenir en arrière : ./novatech.sh demarrer"
}

cd "$(dirname "${BASH_SOURCE[0]}")"
commande="${1:-aide}"
case "$commande" in
    aide|-h|--help) aide; exit ;;
    demarrer|analyste|missions|journal|etat|corriger|arreter|supprimer) preparer ;;
    *) aide >&2; exit 1 ;;
esac

case "$commande" in
    demarrer)  demarrer ;;
    analyste)  compose exec analyste bash ;;
    missions)  compose exec analyste missions ;;
    journal)   compose logs --follow --tail 20 "${@:2}" ;;
    etat)      compose ps --all --format 'table {{.Service}}\t{{.Status}}' ;;
    corriger)  corriger ;;
    arreter)   compose stop ;;
    supprimer) compose down --volumes ;;
esac
