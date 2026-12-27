# NovaTech, l'entreprise simulée

NovaTech est une petite entreprise fictive qui tourne dans Docker : 18 machines, réparties dans deux réseaux, qui travaillent ensemble. Les employés consultent l'intranet, passent des commandes, s'écrivent et déposent des fichiers. Toi, tu es l'analyste sécurité, et ASTSU est installé sur ta machine.

```
  Zone des bureaux  172.30.10.0/24              Zone des serveurs  172.30.20.0/24

  postes, téléphones, imprimante, caméra
  DNS, mail, intranet, fichiers                 API ──────► base de données ◄── sauvegarde
                                                 ▲  └─────► cache
                          boutique (www) ────────┘

                  toi (analyste) : tu as accès aux deux zones
```

Les deux réseaux sont coupés d'Internet et aucun port n'est publié sur ton ordinateur.

## Démarrer

Il faut Docker 25 ou plus récent avec Compose (inclus dans Docker Desktop), environ 3 Go de disque et une connexion Internet la première fois.

```bash
git clone https://github.com/Sunnoogo77/ASTSU.git
cd ASTSU/entreprise
./novatech.sh demarrer
./novatech.sh analyste
```

Sous Windows, dans PowerShell, remplace `./novatech.sh` par `.\novatech.ps1`. Si Windows refuse d'exécuter le script : `powershell -ExecutionPolicy Bypass -File .\novatech.ps1 demarrer`.

Les images seront bientôt sur Docker Hub : le script suffira alors, sans cloner le dépôt. En attendant, il les construit sur ta machine.

| Commande | Effet |
|---|---|
| `demarrer` | Lance l'entreprise, avec ses erreurs de sécurité |
| `analyste` | Ouvre un terminal sur ta machine d'analyste |
| `missions` | Lance l'audit guidé |
| `journal [NOM]` | Affiche l'activité en direct, par exemple `journal www` |
| `etat` | Liste les machines |
| `corriger` | Corrige les erreurs, pour comparer avant et après |
| `arreter` | Éteint les machines, sans rien perdre |
| `supprimer` | Supprime les machines et leurs données |

## Ton audit

Ouvre deux terminaux : l'un avec `./novatech.sh missions`, l'autre avec `./novatech.sh analyste` pour scanner.

1. **Inventorier.** `astsu -F 172.30.10.0/24` montre la zone des bureaux.
2. **Enquêter.** `astsu -sV ADRESSE` identifie les services d'une machine. `curl` et `nmap` sont aussi installés.
3. **Étendre.** Trouve la seconde zone, puis scanne-la.
4. **Corriger.** `./novatech.sh corriger`, puis relance les mêmes scans. Qu'est-ce qui a disparu ?
5. **Changer de camp.** Pendant un scan `-sV`, regarde `./novatech.sh journal www intranet`. ASTSU s'y annonce sous son nom : c'est ce que verrait un défenseur.

<details>
<summary>Les machines et les erreurs à trouver (corrigé)</summary>

| Adresse | Machine | Rôle | Erreur volontaire |
|---|---|---|---|
| 172.30.10.2 | dns | Noms des machines | |
| 172.30.10.10 et 172.30.20.10 | www | Boutique (nginx) | |
| 172.30.10.13 | fichiers | Partage Samba | FTP anonyme, en clair |
| 172.30.10.14 | mail | Postfix et Dovecot | |
| 172.30.10.15 | intranet | Apache | |
| 172.30.10.20 | desktop-compta | Poste Windows simulé de Claire | |
| 172.30.10.21 | macbook-design | Mac simulé de Marc | |
| 172.30.10.22 | dev-linux | Poste Linux avec SSH | |
| 172.30.10.30 | iphone-direction | iPhone simulé | |
| 172.30.10.31 | pixel-8 | Téléphone Android simulé | |
| 172.30.10.40 | imprimante-accueil | Imprimante simulée | |
| 172.30.10.41 | camera-entrepot | Caméra simulée | |
| 172.30.10.50 | (sans nom) | Machine oubliée | Telnet, absente du DNS |
| 172.30.20.11 | api | API en JSON | |
| 172.30.20.12 | db | MariaDB | |
| 172.30.20.13 | cache | Redis | Aucun mot de passe |
| 172.30.20.14 | sauvegarde | Copie de la base | Sauvegardes en libre accès (8080) |

Ta machine est en `.100` dans chaque zone. L'adresse `.1` est l'ordinateur qui héberge Docker : ne la compte pas dans l'entreprise.

</details>

## Ce qui est simulé

Les serveurs sont de vrais logiciels. Windows, le Mac, les téléphones, l'imprimante et la caméra ne tiennent pas dans un conteneur : on en imite ce qu'un scanner voit, c'est-à-dire les ports, le TTL et l'adresse MAC. Leurs ports acceptent la connexion mais ne répondent rien.

Les données, les personnes et les mots de passe (`lab-...`) sont fictifs. Ne réutilise pas ces réglages ailleurs : plusieurs sont mauvais exprès.

## En cas de problème

- **« Pool overlaps with other one on this address space »** : un autre réseau utilise déjà ces adresses. Coupe ton VPN, ou supprime le réseau Docker en conflit (`docker network ls`).
- **Une machine ne démarre pas** : `./novatech.sh etat`, puis `./novatech.sh journal NOM`.
- **Repartir de zéro** : `./novatech.sh supprimer`, puis `./novatech.sh demarrer`.

Tu découvres Docker ? Commence par le [mini-lab](../lab/README.md), plus léger. Pour vérifier que tout fonctionne : `docker compose exec -T analyste python3 - < verifier.py`.
