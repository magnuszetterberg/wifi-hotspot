"""python3 lab/test_search.py"""

import unittest

from search import parse, readable, similar


def request(data, proto="tcp", port=80, count=1, response=b"",
            dst="10.0.0.2", srcs=("10.0.0.1",)):
    return {"data": data, "text": readable(data), "proto": proto, "port": port,
            "count": count, "response": response, "dst": dst, "srcs": set(srcs)}


REQUESTS = {
    "on": request(b'POST /api/power HTTP/1.1\r\nHost: x\r\n\r\n{"on": true}', count=2),
    "off": request(b'POST /api/power HTTP/1.1\r\nHost: x\r\n\r\n{"on": false}'),
    "ping": request(b"GET /api/ping?n=7 HTTP/1.1\r\n\r\n", count=90, response=b"pong"),
    "red": request(b"\xaa\x01\x03\xff\x00\x00\xad", port=9000),
    "blink": request(b"BLINK", "udp", 9001, dst="10.0.0.20", srcs=("10.0.0.1", "10.0.0.2")),
}


class SearchTest(unittest.TestCase):
    def test_queries(self):
        for query, expected in {
            "": "on off ping red blink",
            "POWER": "on off",
            "power true": "on",
            "-power -ping": "red blink",
            "blink OR ping": "ping blink",
            "true OR false -true": "off",
            "OR blink": "blink",
            "'\"on\": true'": "on",
            "method:get": "ping",
            "path:/api/power re:on.*false": "off",
            "-proto:tcp": "blink",
            "port>80": "red blink",
            "count>1 -count>50": "on",
            "size<8": "red blink",
            'hex:"01 03"': "red",
            "hex:ff0000 OR hex:424c": "red blink",
            "answer:pong": "ping",
            "to:10.0.0.2": "on off ping red",
            "answeredby:10.0.0.2": "ping",
            "-to:10.0.0.2": "blink",
            "from:10.0.0.2": "blink",
            "ip:10.0.0.2 -port:80": "red blink",
            "to:10.0.0.16/28": "blink",
            "from:10.0.0.9": "",
            'starts:"aa 01"': "red",
        }.items():
            with self.subTest(query):
                match = parse(query)
                self.assertEqual([k for k, r in REQUESTS.items() if match(r)], expected.split())

    def test_errors(self):
        for query in ("port:", "-count>", "port:x", "hex:abc", "re:(", "nope:1", "to:10.0", "from:", "path>3"):
            with self.subTest(query), self.assertRaises(ValueError):
                parse(query)

    def test_similar(self):
        for name, expected in {"on": "on off", "ping": "ping", "red": "red", "blink": "blink"}.items():
            match = parse(similar(REQUESTS[name]["data"]))
            self.assertEqual([k for k, r in REQUESTS.items() if match(r)], expected.split())


if __name__ == "__main__":
    unittest.main()
