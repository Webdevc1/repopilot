#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SYSTEM system
#define RUN_ARG data

void from_stdin(void) {
    char data[100] = "ls ";
    size_t len = strlen(data);
    if (fgets(data + len, (int)(100 - len), stdin) != NULL) {
        data[strlen(data) - 1] = '\0';
    }
    SYSTEM(data);  // expect: CWE-78
}

void from_env(void) {
    char cmd[256];
    const char *dir = getenv("BACKUP_DIR");
    snprintf(cmd, sizeof(cmd), "tar czf /tmp/backup.tgz %s", dir);
    FILE *p = popen(cmd, "r");  // expect: CWE-78
    pclose(p);
}

int main(int argc, char *argv[]) {
    char *data = argv[1];
    execl("/bin/sh", "sh", "-c", RUN_ARG, NULL);  // expect: CWE-78
    return 0;
}

/* safe look-alikes */
void fixed_command(void) {
    system("ls -l /var/log");
}

void number_only(void) {
    char cmd[64];
    int n = atoi(getenv("COUNT"));
    snprintf(cmd, sizeof(cmd), "head -n %d /var/log/syslog", n);
    system(cmd);
}

void argument_vector(char *user_file) {
    char *args[] = {"/bin/cat", "--", user_file, NULL};
    execv("/bin/cat", args);
}
