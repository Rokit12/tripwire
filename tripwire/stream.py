"""Synthetic multi-channel stream with planted account-takeover attempts.

~2,000 events over 14 days across four channels (login, device, support,
transaction) for 400 customers. Three attacker groups run kill chains:

  probe (failed logins) -> foothold (login from new device) -> recovery
  hijack (support: change phone / reset 2FA, or password reset) -> payee add
  -> transfer out  (= takeover complete)

Week 1 attackers are unknown. In week 2 the same groups return against new
victims with new devices, but reuse infrastructure (networks, mule payees,
support scripts, phone ranges). Legit noise includes travellers, people
with new phones calling support, typo'd passwords and new payees.
"""
from __future__ import annotations

import random

DAY = 86400.0
T0 = 1_794_000_000.0
COUNTRIES = ["US", "US", "US", "US", "CA", "GB", "DE"]

GROUPS = {
    "vipers": dict(net="185.107.56", country="NL", payees=["NL91MULE0417", "NL20MULE8812"],
                   script="I'm travelling and lost my phone, please update my number", hijack="change_phone",
                   probe=2, phone="+31 6 1200"),
    "simswap": dict(net="102.89.34", country="NG", payees=["GB33MULE5521", "GB71MULE0090"],
                    script="new SIM card, old number stopped working, reset my 2FA", hijack="reset_2fa",
                    probe=0, phone="+44 7700 900"),
    "stuffers": dict(net=None, country="BR", payees=["BR15MULE3301", "BR88MULE7720"],
                     script="", hijack="password_reset", probe=12, phone=""),
}


class Stream:
    def __init__(self, seed: int = 21, n_accounts: int = 400):
        self.r = random.Random(seed)
        self.accounts = []
        for i in range(n_accounts):
            home = self.r.choice(COUNTRIES)
            self.accounts.append({
                "account": f"acct_{i:04d}", "home": home, "net": self._net(),
                "devices": [f"dev_{self.r.getrandbits(28):07x}"], "payees": [f"PAYEE{self.r.getrandbits(20):06d}" for _ in range(2)],
            })
        self.events: list[dict] = []

    def _net(self) -> str:
        return f"{self.r.randint(11, 220)}.{self.r.randint(0, 255)}.{self.r.randint(0, 255)}"

    def _ev(self, ts, acct, channel, action, **kw) -> dict:
        e = {"ts": round(ts, 1), "account": acct["account"], "channel": channel, "action": action,
             "device": kw.pop("device", acct["devices"][0]), "net": kw.pop("net", acct["net"]),
             "country": kw.pop("country", acct["home"]), "home": acct["home"], "amount": kw.pop("amount", 0.0),
             "payee": kw.pop("payee", ""), "text": kw.pop("text", ""), "phone": kw.pop("phone", ""),
             "label": kw.pop("label", "legit"), "attack": kw.pop("attack", ""), "step": kw.pop("step", 0)}
        e.update(kw)
        self.events.append(e)
        return e

    # -- legit behaviour ----------------------------------------------------------------
    def legit(self) -> None:
        r = self.r
        for a in self.accounts:
            for d in range(14):
                if r.random() < 0.19:
                    t = T0 + d * DAY + r.uniform(7, 22) * 3600
                    if r.random() < 0.05:  # typo then success
                        self._ev(t - 30, a, "login", "login_failed")
                    self._ev(t, a, "login", "login_ok")
                    if r.random() < 0.5:
                        self._ev(t + 300, a, "transaction", "card_purchase", amount=round(r.uniform(5, 180), 2))
            if r.random() < 0.03:  # legit support contact about the address
                self._ev(T0 + r.uniform(0, 13) * DAY, a, "support", "change_address", text="we moved, please update my address")
            if r.random() < 0.07:  # new phone, sometimes abroad, sometimes calls support
                t = T0 + r.uniform(0, 13) * DAY
                dev = f"dev_{r.getrandbits(28):07x}"
                travel = r.random() < 0.5
                kw = dict(device=dev, net=self._net() if travel else a["net"], country=r.choice(["FR", "ES", "IT", "MX"]) if travel else a["home"])
                self._ev(t, a, "device", "device_enrolled", **kw)
                self._ev(t + 60, a, "login", "login_ok", **kw)
                if r.random() < 0.6:
                    self._ev(t + 900, a, "support", "change_phone", text="got a new phone, please update my number", **kw)
                a["devices"].append(dev)
            if r.random() < 0.12:  # legit new payee + transfer
                t = T0 + r.uniform(0, 13) * DAY
                p = f"PAYEE{r.getrandbits(20):06d}"
                self._ev(t, a, "transaction", "payee_add", payee=p)
                self._ev(t + 3600 * r.uniform(1, 48), a, "transaction", "transfer", payee=p, amount=round(r.uniform(100, 2500), 2))

    # -- attacks ---------------------------------------------------------------------------
    def attack(self, group: str, victim: dict, t: float, week: int, n: int) -> None:
        g = GROUPS[group]
        r = self.r
        net = g["net"] or self._net()  # stuffers use residential botnets: no stable network
        dev = f"fp_{group[:3]}{week}{n}{r.getrandbits(16):04x}"
        kw = dict(device=dev, net=net, country=g["country"], label="fraud", attack=f"{group}-w{week}-{n}")
        step = 1
        if g["probe"]:
            for k in range(g["probe"]):
                self._ev(t + k * 20, victim, "login", "login_failed",
                         **{**kw, "net": self._net() if group == "stuffers" else net, "step": step})
            step += 1
        t += 600
        if group == "simswap":  # hijack recovery first, through the support channel
            self._ev(t, victim, "support", "change_phone", text=g["script"], phone=f"{g['phone']}{r.randint(100, 999)}", **kw, step=step)
            step += 1
            self._ev(t + 600, victim, "support", "reset_2fa", text=g["script"], **kw, step=step)
            step += 1
            self._ev(t + 900, victim, "device", "device_enrolled", **kw, step=step)
            self._ev(t + 960, victim, "login", "login_ok", **kw, step=step + 1)
            step += 2
        else:
            self._ev(t, victim, "device", "device_enrolled", **kw, step=step)
            self._ev(t + 60, victim, "login", "login_ok", **kw, step=step + 1)
            step += 2
            if g["hijack"] == "change_phone":
                self._ev(t + 700, victim, "support", "change_phone", text=g["script"], phone=f"{g['phone']}{r.randint(100, 999)}", **kw, step=step)
            else:
                self._ev(t + 300, victim, "login", "password_reset", **kw, step=step)
            step += 1
        payee = g["payees"][(week + n) % 2]
        self._ev(t + 1800, victim, "transaction", "payee_add", payee=payee, **kw, step=step)
        self._ev(t + 2400, victim, "transaction", "transfer", payee=payee, amount=round(r.uniform(2500, 9000), 2), **kw,
                 step=step + 1, completes=True)

    def build(self) -> list[dict]:
        self.legit()
        victims = self.r.sample(self.accounts, 20)
        plan = [("vipers", 4), ("simswap", 3), ("stuffers", 3)]
        k = 0
        for week in (1, 2):
            for group, n in plan:
                for i in range(n):
                    t = T0 + (week - 1) * 7 * DAY + self.r.uniform(0.5, 6.0) * DAY
                    self.attack(group, victims[k], t, week, i)
                    k += 1
        self.events.sort(key=lambda e: e["ts"])
        for i, e in enumerate(self.events):
            e["id"] = f"ev{i:05d}"
            e["week"] = 1 if e["ts"] < T0 + 7 * DAY else 2
        return self.events


def build(seed: int = 21) -> list[dict]:
    return Stream(seed).build()
