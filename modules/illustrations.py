"""Dessins des appareils. Chaque dessin fait 5 lignes et 17 colonnes au plus."""

ART = {
    "routeur": r"""
   \  |  /
    \ | /
 .---------.
 | o o o o |
 '---------'""",
    "windows": r"""
 .-----------.
 |   ## ##   |
 |   ## ##   |
 '-----------'
    __|_|__""",
    "mac": r"""
   .-------.
   |  _'_  |
   | (___) |
 __|_______|__
 \___________/""",
    "linux": r"""
 .-----------.
 | $ whoami  |
 | > tux_    |
 '-----------'
    __|_|__""",
    "iphone": r"""
   .-----.
   | (_) |
   |     |
   |     |
   '--o--'""",
    "android": r"""
   .-\_/-.
   | o o |
   |     |
   |     |
   '-<o>-'""",
    "web": r"""
 .-----------.
 |o o o  www |
 |-----------|
 | </> ~~~~  |
 '-----------'""",
    "api": r"""
 .-----------.
 | GET  /api |
 |-----------|
 | { "ok":1 }|
 '-----------'""",
    "bdd": r"""
   .-------.
  (_________)
  |  S Q L  |
  (_________)
  (_________)""",
    "fichiers": r"""
  .---.
  |   '------.
  |  ======  |
  |  ======  |
  '----------'""",
    "mail": r"""
 .-----------.
 |\         /|
 | \_______/ |
 |  /     \  |
 '-----------'""",
    "dns": r"""
 .-----------.
 | nom -> IP |
 |-----------|
 | [=====] o |
 '-----------'""",
    "imprimante": r"""
    .-----.
  __|_____|__
 |  o o      |
 |___________|
    |_____|""",
    "camera": r"""
  .--------.
  |  .--.  |=
  | ( () ) |=
  '--'--'--'
      /\ """,
    "iot": r"""
     ) ) )
   .-------.
   |  (o)  |
   |  ===  |
   '-------'""",
    "inconnu": r"""
   .-------.
   | ? ? ? |
   |  ? ?  |
   |   ?   |
   '-------'""",
}

COLORS = {
    "routeur": "yellow", "windows": "bright_blue", "mac": "white", "linux": "bright_yellow",
    "iphone": "white", "android": "green", "web": "cyan", "api": "magenta",
    "bdd": "bright_red", "fichiers": "yellow", "mail": "bright_cyan", "dns": "bright_blue",
    "imprimante": "white", "camera": "bright_magenta", "iot": "bright_green",
    "inconnu": "bright_black",
}


def art(category):
    """Renvoie le dessin, chaque ligne complétée à la même largeur."""
    lines = ART.get(category, ART["inconnu"]).strip("\n").split("\n")
    width = max(map(len, lines))
    return "\n".join(line.ljust(width) for line in lines)
