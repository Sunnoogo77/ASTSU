#!/bin/sh
postconf -e \
    "maillog_file=/dev/stdout" \
    "myhostname=mail.novatech.lab" \
    "mydestination=novatech.lab, mail.novatech.lab, localhost" \
    "mynetworks=127.0.0.0/8" \
    "home_mailbox=Maildir/" \
    "alias_maps=" \
    "inet_protocols=ipv4"
dovecot
exec postfix start-fg
