"""Every rule with a place list against its own plain sub() on made-up text. Usage: same_rules.py CLONE SEED SECONDS"""

import sys
import time

from clones import load, random_source

clone, seed, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
m = load(clone)
r = random_source(seed)
B = "\\"
P = [
    "password",
    "Password",
    "PASSWD",
    "passphrase",
    "pass",
    "pwd",
    "secret",
    "secrets",
    "token",
    "api_key",
    "apikey",
    "API-KEY",
    "access_key",
    "private-key",
    "client_secret",
    "auth_token",
    "cookie",
    "Cookie",
    "Set-Cookie",
    "set-cookie",
    "session_key",
    "DB_",
    "my-",
    "x",
    "9",
    "a_b-c_",
    "é",
    "ü_",
    "ſ",
    "\u0131",
    "\u212a",
    "\u0130",
    "_",
    "-",
    "--",
    ".",
    " ",
    " ",
    " ",
    "  ",
    "\t",
    "\n",
    "\n",
    "\n  ",
    "\r\n",
    ":",
    ":",
    ": ",
    "=",
    "=",
    " = ",
    "=>",
    ":=",
    "|",
    "| ",
    " | ",
    " |\n",
    "|\n",
    ">",
    "**",
    "*",
    "`",
    "'",
    '"',
    B,
    B + '"',
    B + B + '"',
    B + "n",
    B + "t",
    "Zq7Lm4Xw9Kt2",
    "abc12345",
    "Tiger42Paws",
    "a1b2c3d4",
    "hello",
    "12345678",
    ",",
    ";",
    ";",
    "&",
    "?",
    "&amp;",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "<",
    "$",
    "~",
    "~/",
    "/",
    "%",
    "%2F",
    "%2f",
    "%2FUsers%2F",
    "%2Fhome%2F",
    "%40",
    "%3D",
    "%20",
    "%2B",
    "%C3%A4",
    "john",
    "host.example",
    ".png",
    "@",
    "http://",
    "https://h.io/",
    "Bearer ",
    "bearer ",
    "Authorization: ",
    "authorization",
    "Basic ",
    "token ",
    "curl ",
    "docker login ",
    "docker",
    "-u ",
    "-p ",
    "--user ",
    "--password ",
    "&& ",
    "| grep ",
    "ssh-rsa ",
    "ssh-ed25519 ",
    "sk-ssh-ed25519@openssh.com ",
    "ecdsa-sha2-nistp256 ",
    "AAAAB3Nza1",
    "- ",
    "#",
    "[REDACTED]",
    "[JANITOR-REDACTED:assignment]",
    "\ue000",
]
fam = [
    P,
    [p for p in P if p.strip()],
    ["password", "DB_", "-", "_", "a", "9", '"', "'", B, "=", ":", " ", "Zq7Lm4Xw9Kt2", "é", ",", ";", "\n", "|", "**"],
    ["%40", "%2F", "%3D", "%", "a", "b.c", "x-y", "%C3", "%2B", "%20", "4", "0", ".com", " "],
]
n = hits = bad = 0
per: dict[str, int] = {}
end = time.time() + seconds
rules = {**m.PLACES, m.BOLD_VALUE: lambda q: q.names}
while time.time() < end:
    f = r.choice(fam)
    t = "".join(r.choice(f) for _ in range(r.randint(3, 40)))
    q = m.Searched(t)
    for rx, places in rules.items():

        def show(k):
            return f"<{k.start()}:{k.end()}:{k.groups()}>"

        a = rx.sub(show, t)
        b = m.sub_at(rx, show, q, places)
        n += 1
        if a != t:
            hits += 1
            per[rx.pattern[:0] + next(k for k, v in vars(m).items() if v is rx)] = (
                per.get(next(k for k, v in vars(m).items() if v is rx), 0) + 1
            )
        if a != b:
            bad += 1
            print("DIFFERENT", next(k for k, v in vars(m).items() if v is rx), repr(t)[:300]) if bad < 6 else None
print(f"seed {seed}: {n} rule runs, {hits} with a match, {bad} different", per)
