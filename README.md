# ASTSU, le scanner réseau qui explique ce qu'il fait

![ASTSU](.img/ASTSU_bg.jpg)

ASTSU est un outil éducatif pour les étudiants en cybersécurité. Il scanne un réseau comme le ferait Nmap, puis il **dessine** les appareils trouvés et **explique** chaque résultat : ce qu'est un port, pourquoi telle machine est sans doute une base de données, et ce qu'un défenseur devrait corriger.

![Carte d'un réseau d'entreprise simulé](.img/demo-reseau.png)

## À lire avant de scanner

**Ne scanne que tes propres machines, ton lab, ou un réseau dont le propriétaire t'a donné une autorisation écrite.**

- Être connecté à un Wi-Fi (école, café, entreprise) **n'est pas** une autorisation de le scanner.
- Un scan laisse des traces, déclenche des alertes et peut perturber des équipements fragiles.
- Selon le pays et le contexte, tu risques une exclusion, un licenciement ou des poursuites. En France, l'accès frauduleux à un système est puni de 3 ans d'emprisonnement et de 100 000 € d'amende ([Code pénal, article 323-1](https://www.legifrance.gouv.fr/codes/article_lc/LEGIARTI000047052655)). Renseigne-toi sur la loi de ton pays.

Pour t'exercer sans risque, commence par `astsu --demo`, qui n'envoie aucun paquet, puis monte [ton lab](#monter-un-lab). ASTSU demande une confirmation avant de scanner une adresse publique, mais tu restes seul responsable de l'usage que tu en fais.

## Installer

### Avec Docker

```bash
git clone https://github.com/Sunnoogo77/ASTSU.git
cd ASTSU
docker build -t astsu .
docker run --rm -it --network host astsu
```

Pour taper simplement `astsu` :

```bash
echo 'alias astsu="docker run --rm -it --network host astsu"' >> ~/.bashrc
source ~/.bashrc
```

Sous Windows et macOS, Docker tourne dans une machine virtuelle : ASTSU n'y verra pas ton réseau local. Utilise l'installation directe, ou le lab.

### Directement (Python 3.9 ou plus)

```bash
git clone https://github.com/Sunnoogo77/ASTSU.git
cd ASTSU
sudo python3 install.py
```

Sous Windows, lance `python install.py` dans un terminal administrateur. Pour les scans avancés, installe aussi [Npcap](https://npcap.com).

Pour essayer sans installer : `pip install -r requirements.txt`, puis `python3 astsu.py`.

## Commencer

Lance `astsu` sans option pour ouvrir le menu, ou suis ce parcours :

| Étape | Commande | Ce que tu apprends |
|---|---|---|
| 1 | `astsu --demo` | Visiter NovaTech, une entreprise simulée |
| 2 | `astsu --missions` | Mener ton premier audit |
| 3 | `astsu --learn` | Lire les cours : IP, ports, TCP, défense... |
| 4 | `astsu --lab` | Monter un vrai réseau d'entraînement |
| 5 | `astsu -F` | Scanner ce réseau et identifier chaque appareil |
| 6 | `astsu --quiz` | Vérifier ce que tu as retenu |

Après un scan de réseau, ASTSU montre aussi comment les machines travaillent sans doute ensemble (site web, API, base de données). Tape ensuite le numéro d'une machine pour ouvrir sa fiche :

![Fiche détaillée d'une base de données](.img/demo-fiche.png)

## Toutes les commandes de scan

| Commande | Effet |
|---|---|
| `astsu CIBLE` | Analyse complète d'une machine |
| `astsu -F [PLAGE]` | Découvre le réseau et identifie chaque appareil |
| `astsu -d [PLAGE]` | Découvre seulement les machines |
| `astsu -sC CIBLE` | Teste les ports courants |
| `astsu -sP 22,80,8000-8100 CIBLE` | Teste des ports choisis |
| `astsu -sA CIBLE` | Teste les 65 535 ports |
| `astsu -sV CIBLE` | Identifie les services et leurs versions |
| `astsu -sO CIBLE` | Devine le système d'exploitation |

| Réglage | Effet |
|---|---|
| `-p TCP`, `-p UDP`, `-p ICMP` | Choisit le protocole |
| `-st` | Scan SYN (demi-ouvert) |
| `-t 1` | Attente maximale par réponse, en secondes |
| `-i eth0` | Interface réseau à utiliser |
| `-o rapport.json` | Enregistre un rapport (JSON, ou texte pour les autres extensions) |
| `-b` | Affiche les résultats sans les explications |

ASTSU fonctionne sans droits particuliers. Avec `sudo`, il découvre mieux le réseau (ARP), mesure le TTL directement et peut faire un scan SYN.

**Attention si tu connais Nmap** : `-sC` et `-sA` n'y ont pas le même sens. `astsu --learn nmap` donne les correspondances.

## Monter un lab

Le dossier [`lab/`](lab/README.md) contient une mini-entreprise prête à scanner : site web, intranet, API, base de données, cache et poste de travail, sur un réseau coupé d'Internet.

```bash
cd lab
docker compose up -d --build
docker compose run --rm analyste
# puis, dans la machine de l'analyste :
astsu -F
```

Des exercices corrigés t'attendent dans [`lab/README.md`](lab/README.md). Tu préfères VMware ou VirtualBox ? `astsu --lab` te guide.

**Pour aller plus loin**, des projets existants : [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), [DVWA](https://github.com/digininja/DVWA), [Vulhub](https://github.com/vulhub/vulhub) et [Pentest Lab](https://github.com/oliverwiegers/pentest_lab). Ces applications sont volontairement vulnérables : garde-les sur un réseau isolé.

### L'entreprise simulée

Le dossier [`entreprise/`](entreprise/README.md) va plus loin : NovaTech, 18 machines dans deux réseaux, qui travaillent vraiment ensemble. Tu y joues l'analyste sécurité, avec ASTSU installé sur ta machine : tu audites, tu corriges, puis tu compares.

```bash
cd entreprise
./novatech.sh demarrer
./novatech.sh analyste
```

Les images sont construites sur ta machine. Leur publication sur Docker Hub est en préparation.

## Ce qu'ASTSU ne sait pas faire

- Ses identifications sont des **déductions**. La fiche de chaque machine donne les indices et un niveau de confiance.
- Il ne gère que IPv4, et les plages de 1024 adresses au plus.
- Il ne recherche pas de vulnérabilités et n'exploite rien.

## Comment le code est organisé

| Fichier | Rôle |
|---|---|
| `astsu.py` | Ligne de commande |
| `modules/app.py` | Enchaînement des étapes, menu, rapports |
| `modules/scanner.py` | Découverte et scan de ports |
| `modules/service_detection.py` | Lecture des bannières |
| `modules/os_detection.py` | TTL et test ACK |
| `modules/device_profile.py` | Déduction du type d'appareil |
| `modules/network.py` | Interfaces, cibles et plages |
| `modules/ui.py`, `illustrations.py` | Affichage et dessins |
| `modules/knowledge.py`, `lessons.py`, `practice.py`, `lab_guide.py` | Contenu pédagogique |
| `modules/demo.py` | Entreprise simulée |

Lancer les tests : `pip install pytest`, puis `python3 -m pytest`.

[`Plan.md`](Plan.md) détaille le fonctionnement de la première version, écrite pour comprendre l'outil d'origine.

## Origine et licence

ASTSU est une réécriture personnelle de [ASTSU de ReddyyZ](https://github.com/ReddyyZ/astsu), réalisée pour apprendre. Licence [MIT](LICENSE).
