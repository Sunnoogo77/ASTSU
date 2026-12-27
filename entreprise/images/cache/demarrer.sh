#!/bin/sh
# Volontairement sans mot de passe. NOVATECH_CORRIGE=1 en exige un.
if [ "$NOVATECH_CORRIGE" = 1 ]; then
    exec redis-server --save "" --requirepass "$REDIS_PASSWORD"
fi
exec redis-server --save "" --protected-mode no
