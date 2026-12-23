#include <stdio.h>
#include <stdlib.h>

char *read_command(void) {
    return getenv("CMD");
}

void read_line(char *buf, int n) {
    fgets(buf, n, stdin);
}
