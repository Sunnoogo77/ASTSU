# Machine Linux administrable à distance : SERVICE=ssh, ou SERVICE=telnet pour la machine oubliée.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends busybox-static openssh-server \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY demarrer.sh /demarrer.sh
EXPOSE 22 23
CMD ["sh", "/demarrer.sh"]
