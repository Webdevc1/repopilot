from django.db import connection
from django.http import HttpResponse


def search(request):
    q = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT id, title FROM articles WHERE title LIKE '%{q}%'")  # expect: CWE-89
        rows = cursor.fetchall()
    return HttpResponse(str(rows))


def article(request, slug):
    with connection.cursor() as cursor:
        cursor.execute("SELECT body FROM articles WHERE slug = %s", [slug])
        return HttpResponse(cursor.fetchone()[0])
