import sqlite3

DB = sqlite3.connect("reports.db", check_same_thread=False)


def report_by_name(name):
    sql = "SELECT * FROM reports WHERE name = '%s'" % name
    return DB.execute(sql).fetchall()  # expect: CWE-89


def report_by_id(report_id):
    return DB.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchall()
