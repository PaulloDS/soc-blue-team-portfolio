# Estação de auditoria do lab: Alpine 3.22 → OpenSSL 3.5 (sonda grupos ML-KEM)
FROM alpine:3.22
RUN apk add --no-cache bash git openssl nmap nmap-scripts tshark openssh-client \
        python3 py3-pip py3-cryptography py3-yaml py3-matplotlib py3-pytest procps bind-tools coreutils \
 && git clone --depth 1 https://github.com/testssl/testssl.sh.git /opt/testssl \
 && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh
ENV OPENSSL_BIN=openssl
WORKDIR /work
CMD ["bash"]
