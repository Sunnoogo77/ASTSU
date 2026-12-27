#!/bin/sh
# Certificat auto-signé, créé au démarrage : aucune clé privée n'est stockée dans l'image.
set -e
[ -f /etc/nginx/novatech.key ] && exit 0
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=www.novatech.lab" \
    -addext "subjectAltName=DNS:www.novatech.lab" \
    -keyout /etc/nginx/novatech.key -out /etc/nginx/novatech.crt 2>/dev/null
