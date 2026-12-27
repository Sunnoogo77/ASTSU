# Boutique en ligne : nginx sert le site et transmet /api/ au serveur d'API.
FROM nginx:1.28
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY certificat.sh /docker-entrypoint.d/10-certificat.sh
RUN chmod +x /docker-entrypoint.d/10-certificat.sh
COPY boutique.conf /etc/nginx/conf.d/default.conf
COPY index.html /usr/share/nginx/html/index.html
EXPOSE 80 443
