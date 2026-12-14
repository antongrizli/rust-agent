/* Minimal silent stripped OpenSSL HTTPS server that replies 200 to request 1,
 * then crashes with SIGABRT mid-request on request 2 before sending any response. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_use_certificate_file(ctx, "cert.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "key.pem", SSL_FILETYPE_PEM) != 1)
        return 2;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(ls, 4) != 0)
        return 3;
    socklen_t alen = sizeof(addr);
    getsockname(ls, (struct sockaddr *)&addr, &alen);
    printf("%u\n", ntohs(addr.sin_port));
    fflush(stdout);

    int cfd = accept(ls, NULL, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, cfd);
    if (SSL_accept(ssl) != 1)
        return 4;

    char buf[1024];
    int n = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (n <= 0)
        return 5;
    const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    SSL_write(ssl, ok, (int)strlen(ok));

    /* Read 2nd request and crash mid-handler before writing a response! */
    n = SSL_read(ssl, buf, sizeof(buf) - 1);
    if (n > 0)
        abort();
    return 0;
}
