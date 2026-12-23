#include <stdlib.h>
#include <string.h>

char *read_command(void);
void read_line(char *buf, int n);

static void run_it(char *cmd) {
    system(cmd);  // expect: CWE-78
}

static void run_direct(char *cmd) {
    system(cmd);  // expect: CWE-78
}

void dispatch(void) {
    char *c = read_command();
    run_it(c);
    char line[128];
    read_line(line, sizeof(line));
    void (*fn)(char *) = run_direct;
    fn(line);
}

/* safe look-alike: the helper receives a constant */
static void run_fixed(char *cmd) {
    system(cmd);
}

void dispatch_fixed(void) {
    run_fixed("date");
}
