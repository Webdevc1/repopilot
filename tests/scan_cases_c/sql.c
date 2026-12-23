#include <stdio.h>
#include <sqlite3.h>

int find_user(sqlite3 *db, const char *name) {
    char query[256];
    snprintf(query, sizeof(query), "SELECT * FROM users WHERE name = '%s'", name);
    return sqlite3_exec(db, query, NULL, NULL, NULL);  // expect: CWE-89
}

int main(int argc, char **argv) {
    sqlite3 *db;
    sqlite3_open("app.db", &db);
    find_user(db, argv[1]);
    lookup_safely(db, argv[1]);
    return 0;
}

/* safe look-alike: a prepared statement with a bound parameter */
int lookup_safely(sqlite3 *db, const char *name) {
    sqlite3_stmt *stmt;
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, NULL);
    sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
    return sqlite3_step(stmt);
}
