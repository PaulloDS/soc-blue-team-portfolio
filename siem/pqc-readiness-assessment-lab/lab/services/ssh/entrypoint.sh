#!/bin/sh
# Gera host keys de laboratório e escolhe o KEX PQ suportado pela versão do OpenSSH.
set -e
MODE="${SSH_MODE:-baseline}"
mkdir -p /etc/ssh/lab /run/sshd
[ -f /etc/ssh/lab/ssh_host_rsa_key ]      || ssh-keygen -q -t rsa -b 2048 -N '' -f /etc/ssh/lab/ssh_host_rsa_key
[ -f /etc/ssh/lab/ssh_host_ecdsa_key ]    || ssh-keygen -q -t ecdsa -b 256 -N '' -f /etc/ssh/lab/ssh_host_ecdsa_key
[ -f /etc/ssh/lab/ssh_host_ecdsa384_key ] || ssh-keygen -q -t ecdsa -b 384 -N '' -f /etc/ssh/lab/ssh_host_ecdsa384_key
[ -f /etc/ssh/lab/ssh_host_ed25519_key ]  || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/lab/ssh_host_ed25519_key
PQ="sntrup761x25519-sha512@openssh.com"
ssh -Q kex | grep -q '^mlkem768x25519-sha256$' && PQ="mlkem768x25519-sha256,${PQ}"
sed "s/@PQ_KEX@/${PQ}/" "/etc/ssh/lab-conf/sshd_${MODE}.conf" > /etc/ssh/lab/sshd_config
id nobody-lab >/dev/null 2>&1 || adduser -D -s /sbin/nologin nobody-lab 2>/dev/null || true
exec /usr/sbin/sshd -D -e -f /etc/ssh/lab/sshd_config
