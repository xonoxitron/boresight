/* Boresight static loopback HTTP healthcheck probe (<2 ms, zero Python startup). */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *path = (argc > 1 && argv[1][0] == '/') ? argv[1] : "/readyz";
    const char *env_port = getenv("BORESIGHT_PORT");
    int port = (env_port && env_port[0]) ? atoi(env_port) : 8787;
    if (port <= 0 || port > 65535) {
        port = 8787;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }

    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return 1;
    }

    char req[256];
    int n = snprintf(
        req,
        sizeof(req),
        "GET %s HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        path
    );
    if (n <= 0 || n >= (int)sizeof(req) || write(fd, req, (size_t)n) != n) {
        close(fd);
        return 1;
    }

    char buf[128];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r < 12) {
        return 1;
    }
    buf[r] = '\0';
    return (strncmp(buf, "HTTP/1.", 7) == 0 && strncmp(buf + 8, " 200", 4) == 0) ? 0 : 1;
}
