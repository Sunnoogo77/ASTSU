# Serveur de fichiers : partage Samba, plus un vieux FTP anonyme que personne n'a coupé.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends samba vsftpd \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --no-create-home --shell /usr/sbin/nologin partage \
    && mkdir -p /partage /srv/ftp /var/run/vsftpd/empty \
    && chown partage /partage \
    && echo "Ancien dépôt FTP. À supprimer après la migration vers Samba." > /srv/ftp/LISEZMOI.txt
COPY smb.conf /etc/samba/smb.conf
COPY vsftpd.conf /etc/vsftpd.conf
COPY demarrer.sh /demarrer.sh
EXPOSE 21 139 445
CMD ["sh", "/demarrer.sh"]
