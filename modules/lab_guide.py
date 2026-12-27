"""Guide affiché par « astsu --lab »."""

GUIDE = """
Un lab est un réseau à toi, isolé, où tu peux tout essayer sans risque.

### Option 1 : Docker, le plus simple

Depuis le dossier d'ASTSU, ces commandes démarrent une petite entreprise (site web, intranet, API,
base de données, cache et poste de travail) sur un réseau coupé d'Internet :

```
cd lab
docker compose up -d --build
docker compose run --rm analyste
```

Tu te retrouves sur la machine de l'analyste. Lance alors :

```
astsu -F
```

Pour tout supprimer : `docker compose --profile outils down`

### Option 2 : VMware ou VirtualBox

1. Crée un réseau **Host-only** : les machines se voient entre elles, mais pas Internet.
2. Installe une machine Linux pour l'analyste, avec ASTSU, puis passe-la en Host-only.
3. Ajoute des cibles : un Ubuntu Server avec un site web, un Windows d'évaluation, ou
   Metasploitable 2, une machine volontairement vulnérable.
4. Fais un **snapshot** de chaque machine pour pouvoir revenir en arrière.

Une machine vulnérable ne doit **jamais** être en mode Bridged ni reliée à Internet.

### Option 3 : des projets existants

- OWASP Juice Shop : une boutique en ligne vulnérable. github.com/juice-shop/juice-shop
- DVWA : un site vulnérable à niveaux de difficulté. github.com/digininja/DVWA
- Vulhub : des dizaines d'environnements Docker. github.com/vulhub/vulhub
- Pentest Lab : un lab complet avec Docker Compose. github.com/oliverwiegers/pentest_lab

### Bientôt : l'entreprise virtuelle d'ASTSU

Un projet compagnon est **en cours de préparation** : des images publiées sur Docker Hub et un
script unique pour déployer une entreprise complète, dont les serveurs communiquent entre eux. Tu y
joueras l'analyste sécurité, avec ASTSU installé sur l'une des machines.
"""
