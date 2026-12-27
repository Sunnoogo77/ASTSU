# Serveur mail : Postfix reçoit les messages, Dovecot permet de les lire.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends dovecot-imapd postfix \
    && rm -rf /var/lib/apt/lists/* /etc/ssl/private/ssl-cert-snakeoil.key \
    && for nom in claire marc support; do useradd --create-home --shell /usr/sbin/nologin "$nom"; done
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY demarrer.sh /demarrer.sh
EXPOSE 25 143
CMD ["sh", "/demarrer.sh"]
