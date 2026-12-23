#include <sys/socket.h>
#include <syslog.h>
#include <stdio.h>

static void log_line(const char *msg) {
    syslog(LOG_ERR, msg);  // expect: CWE-134
}

static void log_line_safely(const char *msg) {
    syslog(LOG_ERR, "%s", msg);
}

void handle_client(int sock) {
    char buf[512];
    ssize_t n = recv(sock, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return;
    buf[n] = '\0';
    log_line(buf);
    log_line_safely(buf);
}
