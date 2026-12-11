from flask import request


def calculator():
    expression = request.args.get("expr")
    return str(eval(expression))  # expect: CWE-95
