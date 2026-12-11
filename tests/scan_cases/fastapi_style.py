from fastapi import FastAPI

app = FastAPI()


@app.get("/items")
def items(q: str, cursor=None):
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")  # expect: CWE-89


@app.get("/items/{item_id}")
def item(item_id: int, cursor=None):
    cursor.execute(f"SELECT * FROM items WHERE id = {item_id}")
