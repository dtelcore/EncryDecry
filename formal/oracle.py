#!/usr/bin/env python3
"""Goal ranking for tamarin-prover --heuristic=o --oraclename=formal/oracle.py.

Tamarin passes the lemma name as the first argument and the open goals on
stdin, one per line as "N: goal". This prints the goal numbers, most urgent
first. Each session key depends on the PSK and six KEM secrets, which all have
proved [reuse] helper lemmas. Listener-side lemmas with an honest connector
also hinge on the encrypted identity box and the signatures inside it, and
connector-side lemmas on the listener's confirmation, so those goals move up.
"""

import re
import sys

PSK = [re.compile(r"!PSK\("), re.compile(r"KU\( ~?psk")]
SIGNATURES = [re.compile(r"KU\( sign[ED]\("), re.compile(r"!(CSec|CPub|Auth)\(")]
CONFIRM = [re.compile(r"KU\( senc\("), re.compile(r"CWait\(")]
SECRETS = [
    re.compile(r"!(LSec|CSec)\("),
    re.compile(r"KU\( ~[a-z]+(\.\d+)? \)"),
    re.compile(r"(LWait|CWait)\("),
    re.compile(r"!Enc[XKMH]\("),
    re.compile(r"KU\( (kdf|h)\("),
    re.compile(r"!(LPub|CPub|Auth)\("),
]

def ranks_for(lemma: str) -> list[re.Pattern]:
    if lemma == "sl_psk":
        return PSK + SECRETS
    if lemma.startswith(("sl_", "al_")) or lemma in ("secrecy_listener", "agreement_listener"):
        return PSK + [re.compile(r"KU\( senc\(")] + SIGNATURES + SECRETS
    if lemma.startswith(("sc_", "ac_")) or lemma in ("secrecy_connector", "agreement_connector"):
        return PSK + CONFIRM + SECRETS
    return PSK + SECRETS


def main() -> None:
    lemma = sys.argv[1] if len(sys.argv) > 1 else ""
    ranks = ranks_for(lemma)
    goals = []
    for line in sys.stdin:
        number, sep, text = line.partition(":")
        if not (sep and number.strip().isdigit()):
            continue
        rank = next((i for i, pattern in enumerate(ranks) if pattern.search(text)), len(ranks))
        if rank == len(ranks) and re.search(r"KU\( sign[ED]\(", text):
            rank += 1
        goals.append((rank, int(number), number.strip()))
    for _rank, _order, number in sorted(goals):
        print(number)


if __name__ == "__main__":
    main()
