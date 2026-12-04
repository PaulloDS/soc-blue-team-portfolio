# nginx sobre Alpine 3.22 → OpenSSL 3.5.x (ML-KEM / ML-DSA nativos)
FROM alpine:3.22
RUN apk add --no-cache nginx openssl \
 && mkdir -p /run/nginx /etc/nginx/pki \
 && rm -f /etc/nginx/http.d/default.conf
CMD ["nginx", "-g", "daemon off;"]
