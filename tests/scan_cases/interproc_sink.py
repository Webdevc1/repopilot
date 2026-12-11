from flask import request


def run_query(cursor, sql):
    cursor.execute(sql)  # expect: CWE-89
    return cursor.fetchall()


def report(cursor):
    year = request.args.get("year")
    return run_query(cursor, "SELECT * FROM sales WHERE year = " + year)
