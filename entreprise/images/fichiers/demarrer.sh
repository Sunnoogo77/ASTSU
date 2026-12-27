#!/bin/sh
# NOVATECH_CORRIGE=1 : le FTP anonyme est coupé, seul Samba reste.
if [ "$NOVATECH_CORRIGE" != 1 ]; then
    touch /var/log/vsftpd.log
    tail -f /var/log/vsftpd.log &
    vsftpd /etc/vsftpd.conf &
fi
exec smbd --foreground --no-process-group --debug-stdout
