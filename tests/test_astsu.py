"""Tests sans accès au réseau : seuls des serveurs locaux (127.0.0.1) sont utilisés."""
import ipaddress
import json
import socket
import threading
from contextlib import contextmanager

import pytest

import astsu
from modules import (app, demo, device_profile, illustrations, knowledge, lessons, network,
                     os_detection, practice, scanner, service_detection, ui)
from modules.models import CLOSED, OPEN, OPEN_FILTERED, Host, PortResult, clean


@contextmanager
def server(reply, wait_request=False):
    """Serveur local qui envoie toujours la même réponse."""
    listener = socket.create_server(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            with client:
                try:
                    if wait_request:
                        client.settimeout(2)
                        client.recv(1024)
                    client.sendall(reply)
                except OSError:
                    pass

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# --- Moteur ---

def test_connect_distingue_ouvert_et_ferme():
    with server(b"") as port:
        closed = free_port()
        results = scanner.scan_ports("127.0.0.1", [port, closed], 1)
    assert {r.port: r.state for r in results} == {port: OPEN, closed: CLOSED}


def test_udp_reponse_silence_et_refus():
    def udp_socket():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        return sock

    with udp_socket() as silent:
        assert scanner.udp_port("127.0.0.1", silent.getsockname()[1], 0.2).state == OPEN_FILTERED
    with udp_socket() as talkative:
        def answer():
            _, client = talkative.recvfrom(100)
            talkative.sendto(b"ok", client)

        threading.Thread(target=answer, daemon=True).start()
        assert scanner.udp_port("127.0.0.1", talkative.getsockname()[1], 1).state == OPEN
    assert scanner.udp_port("127.0.0.1", free_port(socket.SOCK_DGRAM), 1).state == CLOSED


# --- Services ---

def test_reconnait_un_site_et_une_api():
    page = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<title>Lab</title>"
    with server(page, True) as port:
        info = service_detection.identify("127.0.0.1", port, 0.5)
    assert (info["kind"], info["product"]) == ("web", "nginx") and "Lab" in info["banner"]
    with server(b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\n\r\n{}", True) as port:
        assert service_detection.identify("127.0.0.1", port, 0.5)["kind"] == "api"


@pytest.mark.parametrize("greeting, port, service, product", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", 22, "SSH", "OpenSSH_9.6"),
    (b"220 mail ESMTP Postfix\r\n", 25, "SMTP", "mail ESMTP Postfix"),
    (b"220 (vsFTPd 3.0.5)\r\n", 21, "FTP", "(vsFTPd 3.0.5)"),
    (b"\x4a\x00\x00\x00\x0a11.4.4-MariaDB\x00rest", 3306, "MariaDB", "MariaDB 11.4.4-MariaDB"),
])
def test_bannieres(greeting, port, service, product):
    info = service_detection.parse_greeting(greeting, port)
    assert (info["service"], info["product"]) == (service, product)


def test_banniere_malveillante_neutralisee():
    assert "\x1b" not in clean("\x1b[2J\x07[bold]piège[/bold]\r\nsuite")


# --- Réseau ---

def test_lecture_des_ports():
    assert network.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    for wrong in ("0", "70000", "abc", "90-80", ""):
        with pytest.raises(network.TargetError):
            network.parse_ports(wrong)


def test_plages():
    assert network.parse_network("192.168.1.7/24") == ipaddress.ip_network("192.168.1.0/24")
    for wrong in ("10.0.0.0/8", "bonjour"):
        with pytest.raises(network.TargetError):
            network.parse_network(wrong)


def test_cible_publique_refusee_sans_autorisation(monkeypatch):
    monkeypatch.setattr(app, "interactive", lambda: False)
    with pytest.raises(network.TargetError):
        app.check_authorization("8.8.8.8", app.Options())
    app.check_authorization("8.8.8.8", app.Options(authorized=True))
    app.check_authorization("192.168.1.1", app.Options())


# --- Déductions ---

def test_ttl():
    assert [os_detection.initial_ttl(t) for t in (57, 64, 121, 128, 250)] == [64, 64, 128, 128, 255]
    assert os_detection.hops(57) == 7


@pytest.mark.parametrize("ports, ttl, category", [
    ([445, 3389], 128, "windows"), ([445], 64, "fichiers"), ([3306], 64, "bdd"),
    ([80], 64, "web"), ([9100], 64, "imprimante"), ([62078], 64, "iphone"), ([], None, "inconnu"),
])
def test_type_d_appareil(ports, ttl, category):
    host = device_profile.classify(Host("10.0.0.1", ttl=ttl, ports=[PortResult(p, OPEN) for p in ports]))
    assert host.category == category and host.clues


def test_entreprise_simulee_coherente_avec_les_missions():
    hosts = {h.ip: h for h in demo.build()}
    expected = {1: "routeur", 10: "web", 11: "api", 12: "bdd", 13: "fichiers", 14: "mail",
                20: "windows", 21: "mac", 22: "linux", 30: "iphone", 31: "android",
                40: "imprimante", 41: "camera", 50: "inconnu"}
    assert {int(ip.split(".")[-1]): h.category for ip, h in hosts.items()} == expected
    assert practice.MISSIONS[0][1] == {str(len(hosts))}
    assert [p.port for p in hosts["10.10.0.50"].open_ports] == [23]


# --- Contenu et interface ---

def test_dessins():
    assert set(illustrations.ART) == set(device_profile.CATEGORIES) == set(illustrations.COLORS)
    for category in illustrations.ART:
        lines = illustrations.art(category).split("\n")
        assert len(lines) == 5 and len(lines[0]) <= 17, category


def test_quiz_et_missions(monkeypatch):
    assert all(0 <= good < len(choices) for _, choices, good, _ in practice.QUIZ)
    answers = iter(["indice", "m2", "carte", "", "faux"] + [next(iter(m[1])) for m in practice.MISSIONS])
    monkeypatch.setattr(practice, "ask", lambda _: next(answers))
    practice.missions()
    assert next(answers, None) is None


def test_cours_et_ports_documentes(capsys):
    for topic in lessons.LESSONS:
        app.show_lesson(topic)
    with pytest.raises(network.TargetError):
        app.show_lesson("inexistant")
    assert all(i.name and i.role for i in knowledge.TCP_PORTS.values())


@pytest.mark.parametrize("arguments, code", [
    ([], 1), (["--demo"], 0), (["--demo", "-b"], 0), (["--learn"], 0), (["--lab"], 0),
    (["-sC"], 1), (["--quiz"], 1), (["-sP", "80", "8.8.8.8"], 1), (["-sP", "abc", "127.0.0.1"], 1),
])
def test_ligne_de_commande(monkeypatch, arguments, code):
    monkeypatch.setattr(app, "interactive", lambda: False)
    monkeypatch.setattr("sys.argv", ["astsu", *arguments])
    assert astsu.main() == code


def test_scan_complet_et_rapports(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "interactive", lambda: False)
    with server(b"SSH-2.0-OpenSSH_9.6\r\n") as port:
        for name in ("r.json", "r.txt"):
            monkeypatch.setattr("sys.argv", ["astsu", "-sP", str(port), "-sV", "127.0.0.1", "-t", "1",
                                             "-o", str(tmp_path / name)])
            assert astsu.main() == 0
    machine = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["machines"][0]
    assert machine["ports"][0]["product"] == "OpenSSH_9.6"
    assert "OpenSSH_9.6" in (tmp_path / "r.txt").read_text(encoding="utf-8")


def test_connexions_simultanees_limitees(monkeypatch):
    """Au-delà de 256 fichiers ouverts, macOS refuserait les connexions."""
    lock, state = threading.Lock(), {"now": 0, "max": 0}

    class SlowSocket(socket.socket):
        def connect(self, _address):
            with lock:
                state["now"] += 1
                state["max"] = max(state["max"], state["now"])
            threading.Event().wait(0.05)
            with lock:
                state["now"] -= 1
            raise ConnectionRefusedError

    monkeypatch.setattr(scanner.socket, "socket", SlowSocket)
    threads = [threading.Thread(target=scanner.scan_ports, args=("127.0.0.1", list(range(1, 81)), 1))
               for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert 0 < state["max"] <= scanner.WORKERS


def test_scan_syn_sur_un_vpn_sans_arp(monkeypatch):
    """Sans ARP possible, l'absence d'adresse MAC ne prouve pas que la machine est absente."""
    import scapy.all as scapy
    monkeypatch.setattr(network, "uses_arp", lambda _ip: False)
    monkeypatch.setattr(scapy, "getmacbyip", lambda _ip: None)
    answer = scapy.IP() / scapy.TCP(flags="SA")
    monkeypatch.setattr(scapy, "sr", lambda packets, **_: (
        [(scapy.IP() / scapy.TCP(dport=80), answer)], []))
    assert [r.state for r in scanner.syn_ports("10.8.0.5", [80], 1)] == [OPEN]


def test_roles_multiples_et_trajet(capsys):
    host = Host("10.0.0.1", ports=[PortResult(p, OPEN) for p in (22, 80, 443, 3306)])
    assert device_profile.service_categories(host) == {"web": [80, 443], "bdd": [3306]}
    ui.service_gallery(host)
    assert "plusieurs rôles" in capsys.readouterr().out
    ui.request_path(demo.build())
    assert "10.10.0.12" in capsys.readouterr().out
    ui.request_path([host])
    assert capsys.readouterr().out == ""


def test_appareil_inconnu_avec_port_ouvert():
    """La fiche ne doit pas nier un port ouvert quand elle ne sait pas conclure."""
    telnet = demo.build()[-1]
    assert telnet.category == "inconnu"
    assert "23 (Telnet)" in telnet.clues[0]
    assert not any("aléatoire" in clue for clue in telnet.clues)
