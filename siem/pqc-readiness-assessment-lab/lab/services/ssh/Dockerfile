# OpenSSH em Alpine 3.22 (OpenSSH 10.x → mlkem768x25519-sha256 disponível)
FROM alpine:3.22
RUN apk add --no-cache openssh-server openssh-client
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
