import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.get("/files/{path}")
async def read_file(path: str):
    with open(path) as f:  # expect: CWE-22
        return {"content": f.read()}


@app.get("/convert")
async def convert(src: str):
    subprocess.run(f"convert {src} out.png", shell=True)  # expect: CWE-78
    return {"ok": True}


@app.get("/page/{n}")
async def page(n: int):
    with open(f"/srv/pages/{n}.html") as f:
        return {"content": f.read()}
