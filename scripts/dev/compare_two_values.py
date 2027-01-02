"""Two made-up values in one URL: is the second readable only in the new version? Usage: compare_two_values.py OLD NEW SEED..."""

import sys
from collections import Counter

from clones import random_source, run_lines

old, new, *seeds = sys.argv[1:]
LETTERS = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SIGNS = "|<>()[]{}!$%*+/?@^~:=.-_"
FIRST = ["password", "token", "api_key", "secret", "access_token", "session_key", "client_secret"]
SECOND = [
    "PGPASSWORD",
    "SSHPASS",
    "REDISCLI_AUTH",
    "MYSQL_PWD",
    "auth",
    "jwt",
    "sid",
    "otp",
    "pin",
    "GH_PAT",
    "code",
    "state",
    "nonce",
    "key",
    "k",
    "user",
    "login",
    "hash",
    "sign",
    "X-Amz-Signature",
    "X-Amz-Credential",
    "id_token",
    "refresh",
    "csrf",
    "ticket",
    "apikey",
    "passcode",
    "passwort",
    "secretKey",
    "userPassword",
    "db.password",
    "credential",
    "page",
    "q",
]


for seed in seeds:
    rng = random_source(int(seed))
    items, lines = [], []
    for _ in range(4000):
        v1 = "".join(rng.choice(LETTERS) for _ in range(rng.randint(10, 24))) + "7k"
        n = rng.choice([4, 5, 6, 7, 8, 10, 14, 20])
        v2 = "".join(rng.choice(LETTERS) if rng.random() < 0.9 else rng.choice(SIGNS) for _ in range(n))
        name = rng.choice(SECOND)
        items.append((name, v2))
        lines.append(f"GET /a?{rng.choice(FIRST)}={v1}&{name}={v2}&page=2 HTTP/1.1")
    a, b = run_lines(old, lines), run_lines(new, lines)
    strong: Counter[str] = Counter()
    weak: Counter[str] = Counter()
    samples: dict[bool, list[str]] = {}
    for (name, v2), x, y in zip(items, a, b):
        if f"={v2}&page" in y and v2 not in x:
            is_strong = len(v2) >= 8 and any(c.isalpha() for c in v2) and any(c.isdigit() for c in v2)
            (strong if is_strong else weak)[name] += 1
            samples.setdefault(is_strong, []).append(y)
    print(
        f"seed {seed}: second value readable only in new: strong {sum(strong.values())}, weak {sum(weak.values())} of {len(lines)}"
    )
    print("   strong by name:", dict(strong.most_common()))
    print("   weak by name:", dict(weak.most_common()))
    for s in samples.get(True, [])[:5]:
        print("     ", s)
