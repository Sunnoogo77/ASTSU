# Le mini-lab ASTSU

Une petite entreprise en conteneurs, sur un réseau coupé d'Internet. Aucun port n'est publié sur ta machine.

| Machine | Adresse | Rôle |
|---|---|---|
| `web` | 172.30.50.10 | Site web (nginx) |
| `api` | 172.30.50.11 | API backend en JSON |
| `db` | 172.30.50.12 | Base de données MariaDB |
| `cache` | 172.30.50.13 | Redis |
| `intranet` | 172.30.50.14 | Second site web (Apache) |
| `poste-compta` | 172.30.50.20 | Poste de travail, sans service |
| `analyste` | 172.30.50.100 | Toi, avec ASTSU |

## Démarrer

Il faut Docker avec Compose. Depuis ce dossier :

```bash
docker compose up -d --build
docker compose run --rm analyste
```

Dans la machine de l'analyste :

```bash
astsu -F
```

## Exercices

1. Combien de machines trouves-tu ? L'une d'elles n'a aucun port ouvert : comment sait-on qu'elle existe ?
2. Quels logiciels servent `web` et `intranet` ? Utilise `-sV`.
3. Le port 8000 est ouvert sur `api`. Qu'est-ce qui prouve qu'il s'agit d'une API et non d'un site ?
4. Scanne `db` avec et sans `-st`. Le résultat change-t-il ? Et la méthode ?
5. Une machine a une erreur de configuration grave. Laquelle, et comment la corriger ?

<details>
<summary>Réponses</summary>

1. Six machines d'entreprise, plus la tienne. L'adresse 172.30.50.1, si elle apparaît, est l'ordinateur qui héberge Docker. `poste-compta` répond aux requêtes ARP même sans port ouvert.
2. nginx et Apache (httpd), annoncés dans l'en-tête `Server`.
3. Elle répond en JSON, avec l'en-tête `Content-Type: application/json`.
4. Le résultat est le même. Avec `-st`, la poignée de main TCP n'est jamais terminée.
5. `cache` : Redis répond sans mot de passe. Il faut activer l'authentification et n'autoriser que l'API à s'y connecter.

</details>

## Arrêter et supprimer

```bash
docker compose --profile outils down -v
```

## La suite

Une version plus complète est en cours de préparation : des images publiées sur Docker Hub et un script unique pour déployer une entreprise entière.
