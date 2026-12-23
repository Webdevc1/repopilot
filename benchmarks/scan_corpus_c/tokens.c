#include <stdio.h>
#include <string.h>

void first_word(void) {
    char line[256], word[16];
    if (!fgets(line, sizeof(line), stdin)) return;
    char *tok = strtok(line, " \t\n");
    if (tok) strcpy(word, tok);  // expect: CWE-120
}

void first_word_safely(void) {
    char line[256], word[16];
    if (!fgets(line, sizeof(line), stdin)) return;
    char *tok = strtok(line, " \t\n");
    if (tok) snprintf(word, sizeof(word), "%s", tok);
}
