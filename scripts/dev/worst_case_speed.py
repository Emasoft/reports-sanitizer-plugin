"""CPU time at 40 and 160 KB on shapes that could make a rule of step 2 slow. Usage: worst_case_speed.py CLONE"""

import sys
import time

from clones import load

m = load(sys.argv[1])
R = m.build_rules((["synthuser"], ["synthhost"], ["john_x"]), ()).pre
B = "\\"


def lv(k):
    return "".join(B * (i % 300) + '"a ' for i in range(300, 0, -1))


S = {
    "quotes": "curl " + "'a " * 9,
    "levels": "curl " + lv(0),
    "curl words": "curl 'a | sort b ",
    "next": "curl a | sort ",
    "docker login": "docker login ; ps ",
    "code quote": "pass=a1;b('",
    "code call": "pass=a;b(c.",
    "calls": ';a("x"',
    "mail endings": "a%40b" + ".js" * 9,
    "hash": "a%40b" + ".abcdef1" * 9,
    "names": "a-",
    "names2": "password_",
    "quoted names": '"token',
    "bars": "|token",
    "lines": "token\n ",
    "mail run": "%40a",
    "escapes": "%C3",
    "home": "%2Fhome%2Fa%40",
    "set": "set-cookie",
    "cookie": "cookie: a=1; ",
}
part = int(sys.argv[2])
for k, u in list(S.items())[part::5]:
    row = []
    for size in (40000, 160000):
        head = {"calls": "password=", "mail endings": "", "hash": ""}.get(k, "")
        t = head + (u * (size // len(u) + 1))[:size]
        if k == "mail endings":
            t = "a%40b" + ".js" * (size // 3)
        if k == "hash":
            t = "a%40b" + ".abcdef1" * (size // 8) + ".js"
        if k == "names":
            t += "password=x"
        if k == "escapes":
            t += "%40a.b"
        a = time.process_time()
        m.apply_rules(t, R)
        row.append(time.process_time() - a)
    print(
        f"{k:14} {row[0]:.3f} {row[1]:.3f}  x{row[1] / max(row[0], 1e-4):.1f}",
        "<<< grows faster than the size" if row[1] > 0.15 and row[1] > 6.5 * row[0] else "",
        flush=True,
    )
