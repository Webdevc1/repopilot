#include <stdlib.h>

struct node { struct node *next; int value; };

void free_all(struct node *n) {
    while (n) {
        free(n);
        n = n->next;  // expect: CWE-416
    }
}

void free_all_safely(struct node *n) {
    while (n) {
        struct node *next = n->next;
        free(n);
        n = next;
    }
}
