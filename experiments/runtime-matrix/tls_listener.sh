openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext basicConstraints=CA:FALSE -addext subjectAltName=IP:127.0.0.1,DNS:localhost -keyout /tmp/server.key -out /tmp/server.crt 2>/dev/null
cat /tmp/server.crt >> /etc/ssl/certs/ca-certificates.crt
python3 -B /matrix/tls_listener.py "$1" &
for i in $(seq 1 100); do [ ! -f /tmp/tls-ready ] || break; sleep 0.02; done
test -f /tmp/tls-ready
