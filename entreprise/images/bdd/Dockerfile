# Base de données de la boutique.
FROM mariadb:11.4
# Le dépôt de MariaDB est écarté : on met à jour le système, pas la version de la base.
# gosu ne sert qu'à quitter root : inutile ici, puisque l'image démarre avec l'utilisateur mysql.
RUN rm -f /etc/apt/sources.list.d/mariadb.list /usr/local/bin/gosu \
    && apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
COPY boutique.sql /docker-entrypoint-initdb.d/boutique.sql
USER mysql
EXPOSE 3306
