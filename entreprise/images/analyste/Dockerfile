# Ta machine : un poste Linux avec ASTSU, Nmap pour comparer, et quelques outils réseau.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        curl dnsutils iproute2 iputils-ping nano nmap python3-pip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/astsu
COPY --from=astsu requirements.txt ./
RUN pip install --no-cache-dir --break-system-packages -r requirements.txt
COPY --from=astsu astsu.py ./
COPY --from=astsu modules ./modules
COPY missions.py bienvenue.sh /opt/novatech/
RUN chmod +x astsu.py /opt/novatech/missions.py \
    && ln -s /opt/astsu/astsu.py /usr/local/bin/astsu \
    && ln -s /opt/novatech/missions.py /usr/local/bin/missions \
    && echo '. /opt/novatech/bienvenue.sh' >> /root/.bashrc
WORKDIR /root
# Les noms des machines viennent du serveur DNS de l'entreprise.
CMD ["sh", "-c", "echo 'nameserver 172.30.10.2' > /etc/resolv.conf && exec sleep infinity"]
