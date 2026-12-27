#!/bin/sh
# Erreur volontaire : les sauvegardes sont en libre accès sur le port 8080.
# NOVATECH_CORRIGE=1 coupe ce site.
mkdir -p /sauvegardes
if [ "$NOVATECH_CORRIGE" != 1 ]; then
    python3 -u -m http.server 8080 --directory /sauvegardes &
fi
while true; do
    if mariadb-dump --host=db --user=sauvegarde --password="$DB_PASSWORD" --skip-ssl \
            boutique > /tmp/boutique.sql; then
        mv /tmp/boutique.sql /sauvegardes/boutique.sql
        echo "$(date +%T) base sauvegardée"
    else
        echo "$(date +%T) échec de la sauvegarde"
    fi
    sleep 300
done
