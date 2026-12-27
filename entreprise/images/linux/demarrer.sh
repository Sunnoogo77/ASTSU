#!/bin/sh
# Aucun compte ne permet de se connecter : ces services sont là pour être identifiés.
case "$SERVICE" in
    ssh)
        mkdir -p /run/sshd
        rm -f /etc/ssh/ssh_host_*   # chaque machine crée ses propres clés
        ssh-keygen -A
        exec /usr/sbin/sshd -D -e -o PasswordAuthentication=no ;;
    telnet)
        exec busybox telnetd -F -p 23 ;;
    *)
        echo "SERVICE doit valoir ssh ou telnet" >&2
        exit 1 ;;
esac
