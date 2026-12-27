# Serveur DNS de NovaTech : il connaît le nom de chaque machine.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends dnsmasq-base \
    && rm -rf /var/lib/apt/lists/*
COPY novatech.hosts /etc/novatech.hosts
EXPOSE 53/tcp 53/udp
CMD ["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--log-queries", "--no-resolv", \
     "--no-hosts", "--addn-hosts=/etc/novatech.hosts", "--local=/novatech.lab/", "--user=root"]
