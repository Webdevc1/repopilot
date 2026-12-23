/* A tiny CGI program: /cgi-bin/ping?host=example.com */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *param(const char *query, const char *name) {
    const char *p = strstr(query, name);
    return p ? p + strlen(name) + 1 : NULL;
}

static int valid_host(const char *h) {
    for (; *h; h++)
        if (!isalnum((unsigned char)*h) && *h != '.' && *h != '-') return 0;
    return 1;
}

int ping(void) {
    const char *query = getenv("QUERY_STRING");
    const char *host = param(query, "host");
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    return system(cmd);  // expect: CWE-78
}

int ping_checked(void) {
    const char *query = getenv("QUERY_STRING");
    const char *host = param(query, "host");
    if (!host || !valid_host(host)) return 1;
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "ping -c 1 %s", host);
    return system(cmd);
}
