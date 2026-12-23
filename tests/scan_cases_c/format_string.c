#include <stdio.h>
#include <stdlib.h>
#include <syslog.h>

void log_name(void) {
    char name[64];
    fgets(name, sizeof(name), stdin);
    printf(name);  // expect: CWE-134
    fprintf(stderr, name);  // expect: CWE-134
    syslog(LOG_INFO, name);  // expect: CWE-134
}

void banner(char *out, size_t n) {
    char *motd = getenv("MOTD");
    snprintf(out, n, motd);  // expect: CWE-134
}

/* safe look-alikes */
void log_name_safely(void) {
    char name[64];
    fgets(name, sizeof(name), stdin);
    printf("%s", name);
    fprintf(stderr, "user: %s\n", name);
    puts(name);
}

void constant_format(void) {
    const char *greeting = "hello %s\n";
    printf(greeting, "world");
}
