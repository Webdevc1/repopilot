from flask import request


def search(cursor):
    term = request.form.get("q", "")
    query = "SELECT id FROM items WHERE title LIKE '%" + term + "%'"
    query += " ORDER BY id"
    cursor.execute(query)  # expect: CWE-89
    return cursor.fetchall()
