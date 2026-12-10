"""
SentinalGraph synthetic log generator.

Creates fake authentication logs in the same column format as the LANL dataset:
  time,src_user,dst_user,src_pc,dst_pc,auth_type,logon_type,orientation,result

and a labels file (like LANL's redteam.txt) listing the injected attacks:
  time,user,src_pc,dst_pc,attack_type

Run:
  python generate_logs.py                 # default size (~300k events, a few MB)
  python generate_logs.py --events 1000000 --seed 7

Output goes to data/auth_sample.csv and data/attacks.csv
"""
import argparse
import csv
import os
import random

AUTH_TYPES = ["Kerberos", "NTLM", "Negotiate"]
LOGON_TYPES = ["Network", "Interactive", "RemoteInteractive", "Service"]
DAY = 86400


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--events", type=int, default=300_000, help="normal events")
    ap.add_argument("--users", type=int, default=300)
    ap.add_argument("--computers", type=int, default=150)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    os.makedirs(args.out, exist_ok=True)

    users = [f"U{i}@DOM1" for i in range(1, args.users + 1)]
    pcs = [f"C{i}" for i in range(1, args.computers + 1)]

    # each user has a small set of "usual" computers (a home PC plus a few servers)
    usual = {u: rnd.sample(pcs, rnd.randint(2, 5)) for u in users}

    rows = []  # (time, src_user, dst_user, src_pc, dst_pc, auth, logon, orient, result)

    # ---- normal behaviour: mostly working hours, mostly usual computers, ~2% failures
    for _ in range(args.events):
        u = rnd.choice(users)
        day = rnd.randrange(args.days)
        hour = int(min(23, max(0, rnd.gauss(13, 3.5))))  # peak at ~1 pm
        t = day * DAY + hour * 3600 + rnd.randrange(3600)
        src = usual[u][0]
        dst = rnd.choice(usual[u])
        result = "Fail" if rnd.random() < 0.02 else "Success"
        rows.append((t, u, u, src, dst, rnd.choice(AUTH_TYPES),
                     rnd.choice(LOGON_TYPES), "LogOn", result))

    attacks = []  # (time, user, src_pc, dst_pc, attack_type)

    def add_attack(t, u, src, dst, kind, result="Success"):
        rows.append((t, u, u, src, dst, "NTLM", "Network", "LogOn", result))
        attacks.append((t, u, src, dst, kind))

    # ---- attack 1: brute force (many failures in a few minutes, then a success)
    for _ in range(8):
        u = rnd.choice(users)
        t0 = rnd.randrange(args.days) * DAY + rnd.randrange(DAY - 600)
        src, dst = rnd.choice(pcs), rnd.choice(pcs)
        for k in range(rnd.randint(25, 60)):
            add_attack(t0 + k * rnd.randint(1, 8), u, src, dst, "brute_force", "Fail")
        add_attack(t0 + 400, u, src, dst, "brute_force", "Success")

    # ---- attack 2: lateral movement (one account hops across many computers fast)
    for _ in range(8):
        u = rnd.choice(users)
        t0 = rnd.randrange(args.days) * DAY + rnd.randrange(DAY - 3600)
        hops = rnd.sample(pcs, rnd.randint(12, 25))
        for k in range(1, len(hops)):
            add_attack(t0 + k * rnd.randint(20, 120), u, hops[k - 1], hops[k], "lateral_movement")

    # ---- attack 3: shared/compromised computer (one computer used by many accounts)
    for _ in range(6):
        pc = rnd.choice(pcs)
        t0 = rnd.randrange(args.days) * DAY + rnd.randrange(DAY - 3600)
        for k, u in enumerate(rnd.sample(users, rnd.randint(25, 50))):
            add_attack(t0 + k * rnd.randint(10, 90), u, pc, pc, "shared_device")

    # ---- attack 4: off-hours access (a user active at 2-4 am, which is unusual)
    for _ in range(10):
        u = rnd.choice(users)
        day = rnd.randrange(args.days)
        t0 = day * DAY + rnd.randint(2, 4) * 3600
        for k in range(rnd.randint(5, 15)):
            add_attack(t0 + k * rnd.randint(30, 300), u, usual[u][0], rnd.choice(pcs), "off_hours")

    rows.sort(key=lambda r: r[0])
    attacks.sort(key=lambda r: r[0])

    with open(os.path.join(args.out, "auth_sample.csv"), "w", newline="") as f:
        csv.writer(f).writerows(rows)
    with open(os.path.join(args.out, "attacks.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "user", "src_pc", "dst_pc", "attack_type"])
        w.writerows(attacks)

    print(f"Wrote {len(rows):,} events to {args.out}/auth_sample.csv")
    print(f"Wrote {len(attacks):,} labelled attack events to {args.out}/attacks.csv")
    kinds = {}
    for a in attacks:
        kinds[a[4]] = kinds.get(a[4], 0) + 1
    for k, v in sorted(kinds.items()):
        print(f"  {k}: {v} events")


if __name__ == "__main__":
    main()
    