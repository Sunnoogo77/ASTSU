"""Cours affichés par « astsu --learn ». Le texte est au format Markdown."""

LESSONS = {
    "ethique": ("Scanner sans se mettre en danger", """
Scanner, c'est frapper à toutes les portes d'une machine. Chez toi, c'est un exercice.
Chez quelqu'un d'autre, cela peut être perçu comme la préparation d'une attaque.

**Tu peux scanner** tes propres machines, un lab que tu as monté, ou un réseau dont le
propriétaire t'a donné une autorisation **écrite**.

**Tu ne scannes pas** le Wi-Fi de l'école, du café ou de ton entreprise « juste pour voir ».
Être connecté à un réseau n'est pas une autorisation.

**Les risques sont réels**

- Un scan laisse des traces dans les journaux et déclenche des alertes.
- Un scan trop rapide peut faire tomber un équipement fragile (imprimante, automate).
- En France, l'accès frauduleux à un système est puni de 3 ans de prison et 100 000 €
  d'amende (Code pénal, article 323-1). Chaque pays a ses propres lois : vérifie la tienne.

Une autorisation sérieuse précise **qui** scanne, **quoi**, **quand**, et **qui appeler** en
cas de problème.
"""),
    "reseau": ("Qu'est-ce qu'un réseau ?", """
Un réseau relie des machines pour qu'elles échangent des messages, appelés **paquets**.

| Élément | Son rôle | L'image à retenir |
|---|---|---|
| Switch | Relie les machines d'un même réseau | Le couloir d'un immeuble |
| Routeur | Relie des réseaux différents | La porte de l'immeuble |
| Pare-feu | Autorise ou bloque les paquets | Le gardien |
| Serveur | Rend un service aux autres | Un guichet |
| Client | Demande un service | Un visiteur |

La **passerelle** est le routeur auquel ta machine confie tout ce qui sort du réseau local.

À faire : `astsu -d` liste les machines de ton réseau.
"""),
    "ip": ("Adresses IP, MAC et masque", """
- L'**adresse IP** (192.168.1.10) dit où se trouve la machine. Elle peut changer.
- L'**adresse MAC** (3c:22:fb:…) identifie la carte réseau. Son début révèle le fabricant.

**Lire 192.168.1.0/24** : les 24 premiers bits désignent le réseau, il en reste 8 pour les
machines. Cela donne 256 adresses, dont 254 utilisables : la première nomme le réseau et la
dernière (*broadcast*) s'adresse à tout le monde.

**Adresses privées**, invisibles depuis Internet : `10.0.0.0/8`, `172.16.0.0/12` et
`192.168.0.0/16`.

**ARP** fait le lien entre les deux : « Qui a 192.168.1.10 ? » « Moi, voici mon adresse MAC. »
C'est ainsi qu'ASTSU découvre ton réseau local quand il a les droits administrateur.

Les téléphones récents utilisent une **adresse MAC aléatoire** pour éviter d'être pistés : le
fabricant devient alors impossible à deviner.
"""),
    "ports": ("Les ports", """
Si l'adresse IP est celle d'un immeuble, le **port** est le numéro de l'appartement. Une machine
en a 65 535 en TCP et autant en UDP.

| Plage | Nom | Exemple |
|---|---|---|
| 1 à 1023 | Ports bien connus | 80 pour HTTP, 22 pour SSH |
| 1024 à 49151 | Ports enregistrés | 3306 pour MySQL |
| 49152 à 65535 | Ports dynamiques | Choisis au hasard par les clients |

**Les trois états**

- **Ouvert** : un programme écoute et répond.
- **Fermé** : la machine répond qu'il n'y a personne.
- **Filtré** : pas de réponse, un pare-feu bloque sans doute.

Un port est une **convention**, pas une preuve : rien n'empêche de lancer un site web sur le
port 22. C'est pour cela que `-sV` interroge vraiment le service.
"""),
    "protocoles": ("TCP, UDP et ICMP", """
- **TCP** vérifie que tout arrive, dans l'ordre. C'est une lettre recommandée. Web, SSH et
  bases de données s'en servent.
- **UDP** envoie sans vérifier. C'est une carte postale : rapide, parfois perdue. DNS, appels
  vidéo et jeux s'en servent.
- **ICMP** transporte les messages de service du réseau. `ping` l'utilise. Il n'a pas de ports.

**Conséquence pour le scan** : un port TCP répond toujours quelque chose, sauf pare-feu. En UDP,
le silence est normal, d'où le résultat ambigu « ouvert|filtré ».

À faire : compare `astsu -sP 53 CIBLE` et `astsu -sP 53 -p UDP CIBLE`.
"""),
    "scan": ("Comment fonctionne un scan de ports", """
Une connexion TCP commence par une **poignée de main en trois temps** :

```
 Toi                        Serveur
  | ------- SYN ----------> |   « On peut parler ? »
  | <---- SYN-ACK --------- |   « Oui, je t'écoute »
  | ------- ACK ----------> |   « Parfait »
```

**Scan connect** (par défaut dans ASTSU) : la poignée de main va au bout. Aucun droit spécial,
mais le serveur enregistre la connexion.

**Scan SYN** (`-st`) : on s'arrête après le SYN-ACK et on raccroche avec un RST. Il faut être
administrateur, car on fabrique soi-même le paquet.

On l'appelle « furtif » pour une raison historique : aujourd'hui, les pare-feu et les systèmes de
détection le repèrent très bien.
"""),
    "services": ("Reconnaître un service", """
Savoir que le port 80 est ouvert ne suffit pas : quel logiciel répond ? Beaucoup de services se
présentent d'eux-mêmes. C'est leur **bannière** :

- `SSH-2.0-OpenSSH_9.6` : un serveur SSH et sa version.
- `Server: nginx/1.27` : un serveur web.
- Une réponse en **JSON** : plutôt une API backend qu'un site.

**Pourquoi c'est important** : avec le nom et la version, un défenseur vérifie si une faille est
connue (cherche le logiciel dans la base **CVE**) et planifie la mise à jour.

Une bannière peut être masquée ou falsifiée : c'est un indice, pas une preuve.

À faire : `astsu -sV CIBLE`
"""),
    "os": ("Deviner le système d'exploitation", """
Chaque paquet porte un compteur, le **TTL**. Chaque routeur traversé lui enlève 1, pour éviter
qu'un paquet tourne sans fin. Or les systèmes ne partent pas de la même valeur :

| TTL de départ | Système probable |
|---|---|
| 64 | Linux, macOS, Android, iOS |
| 128 | Windows |
| 255 | Équipement réseau |

Un TTL reçu de **57** vient donc sans doute de 64, après 7 routeurs.

**Limites** : cette valeur se modifie, et 64 ne distingue pas Linux d'un Mac. ASTSU croise donc le
TTL avec les ports, les bannières et le fabricant. Nmap va plus loin en comparant des dizaines de
détails à une base d'empreintes.

À faire : `astsu -sO CIBLE`
"""),
    "entreprise": ("À quoi ressemble un réseau d'entreprise", """
Une entreprise ne met pas tout dans le même réseau : elle le **segmente**.

```
              Internet
                 |
            [ Pare-feu ]
        ________|_________________
       |              |           |
     [ DMZ ]     [ Serveurs ]  [ Postes ]
     site web    base de       comptabilité
     mail        données       développeurs
                 fichiers      imprimantes
```

- **DMZ** : la zone visible depuis Internet. Si le site est piraté, l'intrus y reste bloqué.
- **Serveurs** : la base de données n'accepte que le serveur applicatif.
- **Postes** : ils consultent les services, ils n'en proposent pas.

**Le trajet d'une commande en ligne** : navigateur → serveur web → API → base de données. Chaque
flèche correspond à un port que tu peux retrouver avec ASTSU.

À faire : `astsu --demo` te fait visiter une entreprise simulée.
"""),
    "defense": ("Ce que fait le défenseur après un scan", """
Un scan n'a de valeur que par ce qu'on corrige ensuite.

1. **Inventorier** : connais-tu chaque machine trouvée ? Un appareil inconnu est une alerte.
2. **Réduire** : chaque port ouvert inutile est une porte de trop. Arrête le service.
3. **Restreindre** : une base de données ne parle qu'à son application.
4. **Chiffrer** : Telnet devient SSH, FTP devient SFTP, HTTP devient HTTPS.
5. **Mettre à jour** : compare les versions aux failles connues.
6. **Recommencer** : un réseau change chaque jour. Compare les scans dans le temps
   (`-o rapport.json`).
"""),
    "nmap": ("D'ASTSU à Nmap", """
Nmap est l'outil de référence des professionnels. ASTSU t'y prépare et affiche la commande Nmap
équivalente après chaque scan.

**Attention, les options n'ont pas toutes le même sens :**

| But | ASTSU | Nmap |
|---|---|---|
| Découvrir les machines | `-d` | `-sn` |
| Ports courants | `-sC` | `-F` (liste différente) |
| Tous les ports | `-sA` | `-p-` |
| Ports choisis | `-sP 22,80` | `-p 22,80` |
| Scan SYN | `-st` | `-sS` |
| Services et versions | `-sV` | `-sV` |
| Système | `-sO` | `-O` |

Piège : dans Nmap, `-sC` lance des scripts et `-sA` est un scan ACK.
"""),
}
