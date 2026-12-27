"""API de la boutique NovaTech.

GET  /produits   liste des produits (gardée 30 secondes en cache)
GET  /commandes  nombre de commandes
POST /commandes  nouvelle commande : {"produit_id": 1, "client": "claire"}
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pymysql
import redis

# Le mot de passe n'est utilisé que si le cache en demande un (version corrigée).
PASSWORD = os.environ["REDIS_PASSWORD"] if os.environ.get("NOVATECH_CORRIGE") == "1" else None
cache = redis.Redis("cache", password=PASSWORD, socket_timeout=2, decode_responses=True)


def query(sql, values=()):
    with pymysql.connect(host="db", user="api", password=os.environ["DB_PASSWORD"],
                         database="boutique", autocommit=True, connect_timeout=3) as base:
        with base.cursor(pymysql.cursors.DictCursor) as cursor:
            cursor.execute(sql, values)
            return cursor.fetchall()


def products():
    stored = cache.get("produits")
    if stored:
        return json.loads(stored)
    rows = query("SELECT id, nom, prix FROM produits")
    for row in rows:
        row["prix"] = float(row["prix"])
    cache.set("produits", json.dumps(rows), ex=30)
    return rows


class Api(BaseHTTPRequestHandler):
    server_version = "NovaTechAPI/1.0"

    def reply(self, status, content):
        body = json.dumps(content, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_request_safely(self, action):
        try:
            self.reply(*action())
        except (pymysql.MySQLError, redis.RedisError) as problem:
            self.log_error("service indisponible : %s", problem)
            self.reply(503, {"erreur": "service momentanément indisponible"})

    def do_GET(self):
        routes = {
            "/": lambda: (200, {"service": "boutique", "statut": "ok"}),
            "/produits": lambda: (200, {"produits": products()}),
            "/commandes": lambda: (200, query("SELECT COUNT(*) AS total FROM commandes")[0]),
        }
        self.handle_request_safely(
            routes.get(self.path, lambda: (404, {"erreur": "adresse inconnue"})))

    def do_POST(self):
        if self.path != "/commandes":
            return self.reply(404, {"erreur": "adresse inconnue"})
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 4096)
            order = json.loads(self.rfile.read(length))
            values = (int(order["produit_id"]), str(order["client"])[:80])
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"erreur": "commande invalide"})

        def create():
            try:
                query("INSERT INTO commandes (produit_id, client) VALUES (%s, %s)", values)
            except pymysql.IntegrityError:
                return 400, {"erreur": "produit inconnu"}
            return 201, {"statut": "commande enregistrée"}

        self.handle_request_safely(create)


ThreadingHTTPServer(("", 8000), Api).serve_forever()
