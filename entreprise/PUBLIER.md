# Publier les images sur Docker Hub

À faire une fois par le mainteneur. Ensuite, un étudiant n'aura plus besoin de cloner le dépôt : le script lui suffira.

## 1. Préparer Docker Hub

1. Crée un compte sur [hub.docker.com](https://hub.docker.com).
2. Dans les réglages du compte, crée un jeton d'accès personnel avec les droits de lecture et d'écriture.

## 2. Envoyer les images

**Depuis GitHub.** Dans le dépôt, ouvre *Settings > Secrets and variables > Actions* et ajoute deux secrets : `DOCKERHUB_USERNAME` (ton compte) et `DOCKERHUB_TOKEN` (le jeton). Lance ensuite *Actions > Entreprise simulée > Run workflow*. Les images ne partent que si les vérifications réussissent.

**Ou depuis ta machine :**

```bash
docker login
NOVATECH_COMPTE=ton-compte ./publier.sh
```

Les douze dépôts `novatech-*` sont créés au premier envoi. Vérifie qu'ils sont publics.

## 3. Activer le téléchargement

Écris ton compte comme valeur par défaut dans les deux scripts :

- `novatech.sh` : `export NOVATECH_COMPTE="${NOVATECH_COMPTE:-ton-compte}"`
- `novatech.ps1` : `$env:NOVATECH_COMPTE = "ton-compte"`

Pour publier une nouvelle version, change `1.0` dans `docker-compose.yml`, puis recommence l'étape 2.
