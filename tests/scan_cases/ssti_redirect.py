from flask import Flask, redirect, render_template_string, request

app = Flask(__name__)


@app.route("/hello/<name>")
def hello(name):
    return render_template_string("<h1>Hello " + name + "</h1>")  # expect: CWE-1336


@app.route("/login")
def login():
    next_url = request.args.get("next", "/")
    return redirect(next_url)  # expect: CWE-601
