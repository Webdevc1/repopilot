#include <stdlib.h>

#define DEBUG 0
static const int ENABLE_SHELL = 0;
static int always_false(void) { return 0; }

void maybe(void) {
    if (DEBUG) {
        system(getenv("DEBUG_CMD"));
    }
    if (ENABLE_SHELL) {
        system(getenv("SHELL_CMD"));
    }
    if (always_false()) {
        system(getenv("OTHER"));
    }
    while (0) {
        system(getenv("LOOP"));
    }
    if (1) {
        system(getenv("LIVE"));  // expect: CWE-78
    }
}
