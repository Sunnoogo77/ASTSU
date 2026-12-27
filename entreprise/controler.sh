#!/usr/bin/env bash
# Contrôle les images construites sur cette machine avec Trivy, avant publication.
# Échoue si une image contient une clé privée ou un mot de passe oublié, ou une faille grave
# pour laquelle un correctif existe.
set -euo pipefail
# Comme dans novatech.sh, « local » désigne les images construites ici.
if [ "${NOVATECH_COMPTE:-}" = local ]; then
    export NOVATECH_COMPTE=""
fi
cd "$(dirname "${BASH_SOURCE[0]}")"

echec=0
for image in $(docker compose -f docker-compose.yml config --images | sort -u); do
    echo "Contrôle de $image"
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v novatech-trivy:/root/.cache/trivy \
        aquasec/trivy:latest image --quiet --scanners vuln,secret --severity HIGH,CRITICAL \
        --ignore-unfixed --exit-code 1 "$image" || echec=1
done
if [ "$echec" = 1 ]; then
    echo "Contrôle échoué : ne publie pas ces images." >&2
    exit 1
fi
echo "Contrôle réussi."
