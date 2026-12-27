# Appareil simulé : poste de travail, téléphone, imprimante ou caméra selon les variables.
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends python3 smbclient \
    && rm -rf /var/lib/apt/lists/*
COPY appareil.py /app/appareil.py
CMD ["python3", "-u", "/app/appareil.py"]
