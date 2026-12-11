"""Code-aware tokenization: getUserName, get_user_name and "get user name" all match."""
import re

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")
_PART = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")
STOP = set("""a an the of to in on at by for from with and or not no is are was were be been it its this that
these those as if then else do does did how what where which when why who whom can could should would will
shall may might must i you we they he she me my our your their there here so than too very just also into
about over under again once all any both each few more most other some such only own same code function
method class file files def return self none true false import""".split())


def _stem(t: str) -> str:
    for suffix in ("ing", "ed", "es", "s"):
        if t.endswith(suffix) and len(t) - len(suffix) >= 3:
            return t[: -len(suffix)]
    return t


def tokenize(text: str):
    out = []
    for word in _WORD.findall(text):
        parts = [p.lower() for piece in word.split("_") for p in _PART.findall(piece)]
        for p in parts:
            if len(p) >= 2 and p not in STOP:
                out.append(_stem(p))
        if len(parts) > 1 and word.lower() not in STOP:
            out.append(word.lower())                    # the whole identifier too, for exact hits
    return out
