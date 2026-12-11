from flask import Flask, redirect, render_template, render_template_string, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")  # expect: CWE-1336


@app.route("/hello2")
def hello_safe():
    return render_template("hello.html", name=request.args.get("name", "world"))


@app.route("/login", methods=["POST"])
def login():
    target = request.args.get("next", "/")
    return redirect(target)  # expect: CWE-601
