#include <stdio.h>
#include <string.h>
#include <libgen.h>

int main(int argc, char **argv) {
    char path[64];
    sprintf(path, "/var/data/%s.txt", argv[1]);  // expect: CWE-120
    FILE *f = fopen(path, "r");  // expect: CWE-22
    if (f) fclose(f);

    char safe[64];
    snprintf(safe, sizeof(safe), "/var/data/%s.txt", basename(argv[1]));
    FILE *g = fopen(safe, "r");
    if (g) fclose(g);
    return 0;
}
