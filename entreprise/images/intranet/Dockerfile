# Intranet des employés, servi par Apache.
FROM httpd:2.4-alpine
RUN apk upgrade --no-cache
COPY index.html /usr/local/apache2/htdocs/index.html
RUN echo 'ServerName intranet.novatech.lab' >> /usr/local/apache2/conf/httpd.conf
EXPOSE 80
