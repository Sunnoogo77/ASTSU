"""Structures de données partagées par tout ASTSU."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import List, Optional

OPEN = "ouvert"
CLOSED = "fermé"
FILTERED = "filtré"
OPEN_FILTERED = "ouvert|filtré"


def clean(text, limit=160):
    """Nettoie un texte reçu du réseau avant de l'afficher.

    Une bannière est écrite par la machine distante : elle peut contenir des
    caractères de contrôle capables de perturber le terminal.
    """
    text = "".join(c if c.isprintable() else " " for c in str(text))
    return " ".join(text.split())[:limit]


@dataclass
class PortResult:
    port: int
    state: str
    proto: str = "TCP"
    reason: str = ""      # ce que la machine a répondu (SYN-ACK, RST, rien...)
    service: str = ""     # nom du service
    product: str = ""     # logiciel et version, si la machine les annonce
    banner: str = ""      # réponse brute, nettoyée
    kind: str = ""        # famille : web, api, bdd, distance...


@dataclass
class Host:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    ttl: Optional[int] = None
    os: str = ""
    category: str = "inconnu"
    confidence: str = ""
    clues: List[str] = field(default_factory=list)
    ports: List[PortResult] = field(default_factory=list)
    is_self: bool = False
    is_gateway: bool = False
    via: str = ""         # comment la machine a été découverte

    @property
    def open_ports(self):
        return [p for p in self.ports if p.state == OPEN]

    def to_dict(self):
        return asdict(self)
