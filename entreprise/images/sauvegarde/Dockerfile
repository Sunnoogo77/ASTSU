# Serveur de sauvegarde : il copie la base toutes les cinq minutes.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends mariadb-client python3 \
    && rm -rf /var/lib/apt/lists/*
COPY sauvegarder.sh /sauvegarder.sh
EXPOSE 8080
CMD ["sh", "/sauvegarder.sh"]
