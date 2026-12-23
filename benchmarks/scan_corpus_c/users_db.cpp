#include <iostream>
#include <string>
#include <pqxx/pqxx>

void find_user(pqxx::connection &conn) {
    std::string name;
    std::getline(std::cin, name);
    pqxx::work txn(conn);
    txn.exec("SELECT id FROM users WHERE name = '" + name + "'");  // expect: CWE-89
    txn.exec_params("SELECT id FROM users WHERE name = $1", name);
    txn.commit();
}
