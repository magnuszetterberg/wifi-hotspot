"""Search language for recorded requests. SYNTAX (shown on the page) describes it."""

import ipaddress
import operator
import re

SYNTAX = [
    ("power", "contains this text (upper and lower case are the same)"),
    ('"two words"', "contains this exact phrase; use '…' if it has double quotes in it"),
    ("-ping", "leave out; works in front of everything below too"),
    ("red OR blue", "either one; other words must still match as well"),
    ("starts:\"GET /api\"", "begins with this text, or these hex bytes for binary data"),
    ("method:POST  path:/api/power", "parts of an HTTP request"),
    ("to:10.42.0.50", "requests to this address; a range works too, like 10.42.0.0/24"),
    ("from:10.42.0.60", "requests from this address"),
    ("answeredby:10.42.0.50", "requests this address answered"),
    ("ip:10.42.0.50", "requests to or from this address"),
    ("proto:udp  port:9000", "how it was sent"),
    ('hex:"aa 01"', "contains these bytes"),
    ("answer:error", "the device's answer contains this text"),
    ("count<3  size>100", "how often it was seen; request size in bytes"),
    ("re:on.*(true|false)", "matches a regular expression"),
]
TOKEN = re.compile(r"""(-?)(?:([A-Za-z]+)([:<>]))?("[^"]*"|'[^']*'|\S+)""")
HTTP = re.compile(r"([A-Z]+) (\S+) HTTP/1\.")
FIELDS = {"answer", "answeredby", "count", "from", "hex", "ip", "method", "path", "port", "proto", "re", "size", "starts",
          "to"}
COMPARE = {":": operator.eq, "<": operator.lt, ">": operator.gt}


def readable(data: bytes) -> str:
    """The data as text, or as hex if it isn't text."""
    try:
        text = data.decode()
        if all(c.isprintable() or c in "\r\n\t" for c in text):
            return text.replace("\r\n", "\n")
    except UnicodeDecodeError:
        pass
    return data.hex(" ")


def similar(data: bytes) -> str:
    """A search term for requests like this one: same HTTP method and path, or same start."""
    if match := HTTP.match(data[:4096].decode("latin-1")):
        start = f"{match[1]} {match[2].partition('?')[0]}"
    else:
        text = readable(data)
        start = data[:2].hex(" ") if text == data.hex(" ") else text.split("\n")[0][:20]
    quote = "'" if '"' in start else '"'
    return f"starts:{quote}{start}{quote}"


def term(field, op, value):
    """A function that says whether a request matches one search term."""
    low = value.lower()
    if field in ("port", "count", "size"):
        if not value.isdecimal():
            raise ValueError(f"{field}{op} needs a number.")
        number, compare = int(value), COMPARE[op]
        return lambda r: compare(len(r["data"]) if field == "size" else r[field], number)
    if op != ":":
        raise ValueError(f"“{field}{op}” only works with port, count and size.")
    if field in ("to", "from", "ip", "answeredby"):
        try:
            network = ipaddress.IPv4Network(value, strict=False)
        except ValueError:
            raise ValueError(f"{field}: needs an IPv4 address, like {field}:10.42.0.50.")

        def address(r):
            to = ipaddress.IPv4Address(r["dst"]) in network
            sent = field in ("from", "ip") and any(ipaddress.IPv4Address(s) in network for s in r["srcs"])
            return {"to": to, "from": sent, "ip": to or sent, "answeredby": to and bool(r["response"])}[field]
        return address
    if field == "text":
        return lambda r: low in r["text"].lower()
    if field == "answer":
        return lambda r: low in readable(r["response"]).lower()
    if field == "starts":
        return lambda r: r["text"].lower().startswith(low)
    if field == "proto":
        return lambda r: r["proto"] == low
    if field in ("method", "path"):
        def http_part(r):
            match = HTTP.match(r["text"])
            if not match:
                return False
            return match[1].lower() == low if field == "method" else low in match[2].lower()
        return http_part
    if field == "hex":
        try:
            wanted = bytes.fromhex(value)
        except ValueError:
            raise ValueError("hex: needs pairs of hex digits, like hex:\"aa 01\".")
        return lambda r: wanted in r["data"]
    if field == "re":
        try:
            pattern = re.compile(value, re.IGNORECASE | re.DOTALL)
        except re.error as e:
            raise ValueError(f"Not a valid regular expression: {e}.")
        return lambda r: bool(pattern.search(r["text"]))
    raise ValueError(f"Unknown filter “{field}:”. To search for that text, put it in quotes.")


def parse(query: str):
    """A function that says whether a request matches the query. ValueError if it's malformed."""
    clauses, joining = [], False  # every clause must match; a clause is a list of alternatives
    for minus, field, op, value in TOKEN.findall(query):
        if value == "OR" and not minus and not field:
            joining = bool(clauses)
            continue
        if not field and value[-1] in ":<>" and value[:-1].lower() in FIELDS:
            raise ValueError(f"Type a value right after “{value}”.")
        if len(value) > 1 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        test = term(field.lower() or "text", op or ":", value)
        wanted = not minus
        check = lambda r, test=test, wanted=wanted: test(r) == wanted  # noqa: E731
        if joining:
            clauses[-1].append(check)
        else:
            clauses.append([check])
        joining = False
    return lambda r: all(any(check(r) for check in clause) for clause in clauses)
