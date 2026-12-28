"""A run's sequence diagram (VIS-1, VIS-4), drawn by tiny-test-harness.

The harness draws a log event sent `to` or received `from` a peer as an
arrow. This writes a run's events and messages into a journal of the
harness's, in the order they happened by the clock that the programs share.
The harness stamps a record with the time it is stored, so the events' own
times are put in afterwards.
"""

from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

import explain
from causes import causes, unread
from choices import ages, choices
from compare import dangers, why_not, worked
from keys import keys
from messages import ATTACK, ATTACKER, PEERS, POSING, SIDES, between, changed, halves, messages, posing
from records import records

sys.path.insert(0, str(Path(__file__).parents[1] / "build" / "tools"))
try:
    from tiny_test_harness.journal import Journal
    from tiny_test_harness.reports import sequence
except ImportError:
    sys.exit("The lab isn't set up: run scripts/setup.sh first.")

# What the diagram shows beside a message. The rest is a click away.
SHOWN = ("sni", "alpn", "versions", "version", "cipher_suite", "key_share", "signature_algorithm", "subjects",
         "authorities", "psk", "ticket", "early", "early_data", "session", "resumed", "alert_level", "undecoded")  # fmt: skip


WITH = {"ticket": "with the ticket", "session id": "with the session's ID", "nothing": "with nothing to go on from"}

# How much a diagram shows (VIS-5). The messages, what went wrong and how it
# ended are always there. The rest is in four groups, each with a checkbox:
# they are the harness's own four, in its order, with the lab's words.
CHOICES, CHECKS, KEYS, INTERNAL = "connections", "events", "logs", "packets"
DETAIL = {
    "tls.sni": CHOICES, "tls.choice": CHOICES,     "tls.psk": CHOICES, "tls.session": CHOICES, "tls.ticket": CHOICES,
    "cert.issuer": CHECKS, "cert.check": CHECKS, "cert.checked": CHECKS,
    "lab.psk": KEYS, "tls.keys": KEYS, "tls.derived": KEYS,
    "tls.record": INTERNAL, "tls.state": INTERNAL,
}  # fmt: skip

# The diagram's words for a handshake, in place of those for a device under test.
WORDS = {
    "connections": "Choices, and what they were made from",
    "events": "Checks of the certificates",
    "logs": "Keys and secrets",
    "packets": "Records, and internal steps such as the library's states",
    "dut": "sent encrypted, or decided by one side",
    "stimulus": "sent in the clear: anyone on the path can read it",
    "infra": "start and end",
    "duration": "took",
    "checks": "",
    "select": "Click a step to read what it does and why, with its fields and bytes.",
    "notes": [
        "Each arrow is one TLS message, whatever record carries it, and each box is something one side decided or checked. Time runs down.",
        "A solid arrow is an encrypted message, and a dashed one is in the clear. That holds for the red ones too.",
        "The messages, and what went wrong, are always shown. The boxes to tick above the diagram add the rest.",
        "Times are from the clock that the programs share, and count from the first event.",
        "A red arrow with a cross is an alert that ended the handshake.",
        "Not connected can be the right ending: to refuse is often TLS's job. Connected, not safe is the one to worry about.",
        "This page shows secrets on purpose: its keys were made for this run, and are never used again.",
    ],
}


# How a run ended, in place of the harness's words for a test. It isn't one: a client that refuses a forged certificate
# has done its job, and one that takes it hasn't, though it gets its answer.
CONNECTED, UNSAFE, REFUSED = "connected", "connected, not safe", "not connected"
# The harness's page gives the ending as classes, a word each, and has colours for its own endings only.
ENDINGS = """.pill.connected { background: var(--ok-tint); color: var(--ok); }
.pill.not.connected { background: var(--stim-tint); color: var(--stim); }
.pill.not.safe { background: var(--bad-tint); color: var(--bad); }
"""
EARLY = {"yes": "early data", "taken": "early data, taken", "skipped": "early data, skipped",
         "too much": "early data, too much to skip"}  # fmt: skip


def plain(e: dict) -> str:
    """What the diagram says below a message's name, for someone who doesn't know the fields. They have their own names,
    and all their values, in the panel that a click opens."""
    name, said = e["message"], []

    def say(field: str, text: str) -> None:
        if field in e:
            said.append(text.format(str(e[field])))

    if "cause" in e:
        said.append(f"why: {e['cause']}")
    said += [f"the {side} can't read it" for side in PEERS if e.get(f"read_by_{side}") is False]
    say("sni", "for {}")
    if "subjects" in e:
        said.append(", ".join(common_name(s) for s in e["subjects"].split(", ")) or "no certificate")
    if e.get("authorities"):
        said.append(f"from {e['authorities']}")
    say("ticket", "for the next connection" if name == "NewSessionTicket" else "shows a ticket")
    say("session", "shows a session's ID")
    if "resumed" in e:
        said.append("goes on from the last connection" if e["resumed"] else "starts anew")
    say("psk", "takes the key {}" if name == "ServerHello" else "has the key {}")
    say(
        "early_data",
        {"ClientHello": "early data follows", "EncryptedExtensions": "takes the early data"}.get(
            name, "good for early data"
        ),
    )
    if "early" in e:
        said.append(EARLY[e["early"]])
    for field in ("alpn", "versions"):
        if field in e:
            said.append(e[field].replace(", ", " or "))
    say("version", "{}")
    say("key_share", "asks for a key of {}" if name == "HelloRetryRequest" else "a key of {}")
    say("cipher_suite", "{}")
    say("signature_algorithm", "signed with {}")
    say("undecoded", "not decoded: {}")
    if e.get("encrypted"):
        said.append("encrypted")
    return " \u00b7 ".join(said)


def message_event(message: dict, cause: str | None = None) -> dict:
    fields = message["fields"]
    event = {
        "level": "error" if fields.get("alert_level") == "fatal" else "info",
        "event": f"tls.{message['way']}",
        "to" if message["way"] == "sent" else "from": message["peer"],
        "message": message["message"],
        **({"cause": cause} if cause else {}),
        **{k: fields[k] for k in SHOWN if k in fields},
        "details": {k: v for k, v in fields.items() if k not in SHOWN} | {"bytes": message["bytes"].hex()},
    }
    if message["encrypted"]:
        event["encrypted"] = True
    return event


def sender(message: dict) -> str:
    return message["program"] if message["way"] == "sent" else message["peer"]


def common_name(name: str) -> str:
    return name.removeprefix("CN=")


def check_label(e: dict) -> str:
    asked = {"dates": "valid now?", "name": f"for {e['wanted']}?", "use": f"meant for {e['wanted']}?",
             "key use": "may its key sign?", "revocation": "not revoked?",
             "strength": "strong enough?", "curve": "its curve taken?"}  # fmt: skip
    return f"{common_name(e['subject'])}: {asked[e['check']]}"


def choice_label(e: dict) -> str:
    return f"chooses the {e['what']}" if e["chosen"] else f"no {e['what']} to choose"


def caption(e: dict) -> tuple[str, str, bool] | None:
    """The label and detail of an event that the lab has words for, and
    whether it went well."""
    kind = e.get("event")
    if kind == "cert.issuer":
        tried = f"{common_name(e['candidate'])} ({e['source']}): " if e["candidate"] else ""
        good = e["result"] in ("issuer", "other name")
        found = "issuer, good signature" if e["result"] == "issuer" else e["result"]
        return f"who issued {common_name(e['subject'])}?", tried + found, good
    if kind == "cert.check":
        good = e["result"] == "good"
        return check_label(e), e["found"] if good else f"{e['result']}: {e['found'] or 'none'}", good
    if kind == "cert.checked":
        good = not e["flags"]
        # Mbed TLS says this of a missing intermediate too, and then no signature is wrong.
        problems = (
            e["problems"]
            .strip()
            .replace(
                "The certificate is not correctly signed by the trusted CA", "It isn't linked to a root that is trusted"
            )
        )
        return f"{common_name(e['subject'])} {'accepted' if good else 'refused'}", problems, good
    if kind == "cert.unfit":
        bad = "certificate's curve not taken" if e["flags"] & explain.BAD_KEY else "certificate not fit for this"
        return bad, e["problems"].strip(), False
    if kind == "cert.unchecked" and e["skipped"] == "revocation":
        return "a revoked certificate, not noticed", "the client has no list", False
    if kind == "cert.unchecked":
        return (
            f"{'certificate' if e['skipped'] == 'everything' else 'name'} not checked",
            f"it is for {e['names']}",
            e["program"] == ATTACKER or bool(e.get("side")),  # they know whom they connect to
        )
    if kind == "lab.reconnect" and e["program"] == "client":
        return "connects again", WITH[e["with"]], True
    if kind == "wire.copied":
        return "sends a copy", f"of what the client sent first: {explain.counted(e['records'])}", True
    if kind == "wire.changed":
        if e["what"] == "offer":
            return "strikes out TLS 1.3", "from what the client offers", False
        return "wipes out the mark", "in the server's random value", False
    if kind == "wire.waits":
        return "has a copy, and waits", f"for {e['seconds']} seconds", True
    if kind == "tls.ticket_age":
        off = f"{abs(e['off']) / 1000:.1f} seconds {'more' if e['off'] > 0 else 'less'}"
        return "is the ticket's age right?", f"no: it is {off}", True
    if kind == "wire.recorded":
        return "has a recording", f"of the whole connection: {explain.counted(e['records'])}", True
    if kind == "lab.leaked":
        return f"gets the key for {e['identity']}", f"{e['key'][:16]}\u2026", True
    if kind == "lab.stolen":
        return f"gets the {e['whose']}'s key", f"for {e['subject']}", True
    if kind == "lab.forged":
        return "makes a certificate", f"for {e['subject']}, by {e['issuer']}", True
    if kind == "lab.lists":
        return "gets a new list", f"of what {e['issuer']} has revoked", True
    if kind == "wire.opened":
        return f"reads the {'request' if e['sender'] == 'client' else 'answer'}", e["text"], False
    if kind == "wire.sealed":
        return "can't open the rest", f"{explain.counted(e['records'])}, encrypted", True
    if kind == "lab.no_early_data":
        return "takes no early data now", "though it did before", True
    if kind == "tls.ticket":
        return "was this ticket used?", "yes: it isn't taken again" if e["result"] == "used before" else "no", True
    if kind == "tls.early_data":
        taken = e["result"] == "taken"
        return f"early data {e['result']}", "" if taken else "it sends the request again", True
    if kind == "app.order":
        again = e["orders"] != "1"
        return "does the order again" if again else "does the order", f"orders so far: {e['orders']}", not again
    if kind == "lab.forgot":
        return "forgets the sessions", "it was started again", True
    if kind == "tls.session":
        label = "keeps the session" if e["result"] == "kept" else "a session by this ID?"
        found = {"kept": f"{e['id'][:16]}\u2026", "known": "it remembers it", "unknown": "it knows none"}
        if e.get("made_up"):
            return label, "none: the client made it up", True
        return label, found[e["result"]], True
    if kind == "lab.ticket_key":
        return "another key for tickets", "it can't open the old ones", True
    if kind == "tls.sni":
        good = bool(e["chosen"])
        if good and (e.get("by_key") or e.get("resumed")):  # it sends no certificate
            return f"SNI: {e['asked']}", "it answers as this host", good
        return f"SNI: {e['asked']}", f"certificate for {e['chosen']}" if good else "no certificate for it", good
    if kind == "tls.no_alpn":
        return "no protocol named", "it takes no client without ALPN", False
    if kind == "lab.psk" and e["program"] == ATTACKER:
        return f"got the key for {e['identity']}", f"{e['key'][:16]}\u2026", True
    if e.get("side") and kind in ("app.request", "app.answer"):  # someone in between
        reads = (kind, e["side"]) in (("app.request", "server"), ("app.answer", "client"))
        return f"{'reads the' if reads else 'sends another'} {kind.removeprefix('app.')}", e["text"], False
    if kind == "app.answer" and e["program"] == ATTACKER:
        return "gets the answer", e["text"], False
    if kind == "lab.psk":
        return f"has a key for {e['identity']}", f"{e['key'][:16]}\u2026", True
    if kind == "tls.choice":
        return choice_label(e), e["chosen"] or "none in common", bool(e["chosen"])
    if kind == "tls.psk":
        good = e["result"] == "known"
        return f"a key for {e['identity']}?", "it has one" if good else "it has none", good
    if kind == "tls.keys":
        return e["name"], f"from the {e['made_from']}", True
    if kind == "tls.derived":
        return e["name"], f"from the {e['made_from']}" if "made_from" in e else "", True
    if kind == "tls.record":
        label = f"{'sends' if e['way'] == 'sent' else 'reads'} a record: {e['type']}"
        size = f"{e['length']} byte{'' if e['length'] == 1 else 's'}"
        if e.get("skipped"):
            return label, f"{size}, skipped: early data", True
        if not e["holds"] and not e["keys"]:
            return label, f"{size}, encrypted", True
        if not e["holds"]:  # it may not have been encrypted with them, or at all
            return label, f"{size}, can't be opened with the {e['keys'].removeprefix('the ')}", True
        return label, f"{size}, {e['keys'] or 'in the clear'}", True
    if kind == "tls.state":
        return f"goes on to {e['entered']}", f"done with {e['left']}", True
    if kind == "tls.connected":
        return "handshake done", ", ".join(x for x in (e["version"], e["alpn"]) if x), True
    if kind in ("app.request", "app.answer"):
        return ("early " if e.get("early") else "") + kind.removeprefix("app."), e["text"], True
    if kind == "lab.timeout":
        return "stopped: out of time", f"it hadn't ended after {e['seconds']} seconds", False
    if kind == "lab.failed":
        return f"{e['what']} failed", e["error"], False
    return None


def in_the_clear(step: dict, event: dict) -> bool:
    """Whether a step is a message or a record that anyone on the path can read."""
    if step["kind"] == "arrow":
        return not event.get("encrypted")
    return event.get("event") == "tls.record" and bool(event["holds"]) and not event["keys"]


def for_the_lab(model: dict) -> dict:
    """The harness's diagram, in the lab's words, and with the lab's groups."""
    got_it = any(s["record"]["attributes"].get("event") in ("lab.leaked", "lab.stolen") for s in model["steps"])
    whose = next((s["record"]["attributes"]["whose"] for s in model["steps"]
                  if s["record"]["attributes"].get("event") == "lab.stolen"), "client")  # fmt: skip
    on_the_path = "on the path, and gets the key later" if got_it else "on the path, without keys"
    if any(
        (s["source"], s["record"]["attributes"].get("event")) == (ATTACKER, "lab.psk")
        or s["record"]["attributes"].get("whose") == "client"
        for s in model["steps"]
    ):
        on_the_path = "with the client's key"
    if any(s["record"]["attributes"].get("side") for s in model["steps"]):
        theirs = "a CA" if whose in ("intermediate", "root") else f"the {whose}"
        on_the_path = f"in between, with {theirs}'s key"
    for participant in model["participants"]:
        participant["role"] = on_the_path if participant["id"] == ATTACKER else f"TLS {participant['id']}"
    test = model["test"]
    test["outcome"] = REFUSED if test["outcome"] != "passed" else UNSAFE if test["message"] else CONNECTED
    model["steps"] = [s for s in model["steps"] if s["record"]["type"] != "dut.started"]
    for step in model["steps"]:
        event = {"program": step["source"], **step["record"]["attributes"]}
        if "message" in event:
            step["detail"] = plain(event)
        if step["kind"] == "marker":
            step["label"] = step["label"].replace("test function", "run")
        elif step["kind"] == "note" and (told := caption(event)):
            step["label"], step["detail"], good = told
            shown = not good or (event["program"], event["event"]) == (ATTACKER, "lab.psk")
            step["group"] = "" if shown else DETAIL.get(event["event"], "")
            step["style"] = "rejected" if not good else "stimulus" if in_the_clear(step, event) else "dut"
        elif step["kind"] == "arrow" and in_the_clear(step, event):
            step["reply"] = True  # which the harness draws dashed
            if step["style"] == "dut":  # a fatal alert stays red
                step["style"] = "stimulus"
        elif step["group"]:
            step["group"] = INTERNAL
    return model


def story(timeline: list[dict], tls: str | None) -> list[tuple[float, str, dict]]:
    """(time, program, event) for each step worth showing, in order. `tls` is
    the version that the two sides agree on, or None."""
    if not between(timeline):
        return told_of(timeline, tls)
    steps = []
    told = {e["event"] for e in timeline}
    how = "forged" if "lab.forged" in told else "stolen" if "lab.stolen" in told else "between"
    for number, half in halves(timeline).items():
        role, prefix = SIDES[number], explain.WHO[how][SIDES[number]]
        for t, program, event in told_of(half, tls, how, served(timeline)):
            who = event.get("from", program)  # who did it: of a message, its sender
            # What is said of the attacker by that name needs no word of who it is.
            named = event["event"].startswith("app.") or event.get("about", {}).get("text", "").startswith(
                "The attacker"
            )
            if who == role and "about" in event and not named:
                event["about"] = {**event["about"], "text": f"{prefix}\n\n{event['about']['text']}"}
            event |= {way: ATTACKER for way in ("to", "from") if event.get(way) == role}
            steps.append((t, ATTACKER if program == role else program, event))
    return sorted(steps, key=lambda step: step[0])


def served(timeline: list[dict]) -> str:
    """The server's hosts, which an attacker in between doesn't name."""
    return next((e["hosts"] for e in timeline if e["event"] == "lab.listening" and "hosts" in e), "")


def told_of(
    timeline: list[dict], tls: str | None, attacked: str = "", hosts: str = ""
) -> list[tuple[float, str, dict]]:
    """The same, of a run whose attacker, if any, isn't in between. If this is
    one half of a run with one who is, `attacked` says with whose key: between
    (the client's) or stolen (the server's)."""
    told = [m for program in PEERS for m in messages(timeline, program)]
    posed = posing(timeline)
    attack = POSING if posed else ATTACK
    by_key = any(e["event"] == "lab.psk" for e in timeline)  # instead of certificates
    poses = explain.POSES if by_key else explain.POSES_BY_CERTIFICATE

    def explained(program: str, how, e: dict, *more: object) -> dict | None:
        """An attacker with the client's key does what a client does, and is explained as one."""
        if not posed or program != ATTACKER or e.get("event") in ("lab.psk", "lab.stolen", "cert.unchecked"):
            return how(e, *more)
        about = how({**e, "program": "client"}, *more)
        return about and {**about, "text": f"{poses}\n\n{about['text']}"}

    early = {m["connection"] for m in told if m["message"] == "ClientHello" and "early_data" in m["fields"]}
    offered = {m["connection"]: m["fields"].get("versions", "") for m in told if m["message"] == "ClientHello"}
    struck = bool(changed(timeline))
    tls13 = tls == "1.3" or (tls is None and "TLS 1.3" in offered.get(1, ""))
    why = causes(timeline)
    steps = [(m["t"], m["program"], message_event(m, why.get((m["program"], m["t"])))) for m in told]
    for received, sent in unread(told):  # it is one that the other side sent, so it isn't an arrow of its own
        steps[received][2]["message"] = steps[sent][2]["message"]
        steps[sent][2][f"read_by_{told[received]['program']}"] = False
    hosts = hosts or served(timeline)
    refused = any(e["event"] == "tls.no_alpn" for e in timeline)  # a client without ALPN
    by_id = any(e["event"] == "tls.session" for e in timeline)  # the server remembers TLS 1.2's sessions
    for m, (_, _, event) in zip(told, steps, strict=True):
        fields = {**m["fields"], **event, "by_key": by_key, "by_id": by_id, "offered": offered.get(m["connection"], ""),
                  "no_version": tls is None, "early_offered": m["connection"] in early, "hosts": hosts, "refused": refused, "struck": struck}  # fmt: skip
        who, name = sender(m), event["message"]
        if posed and who == ATTACKER:
            about = explain.message(name, "client", fields, tls13)
            event["about"] = about and {**about, "text": f"{poses}\n\n{about['text']}"}
        else:
            event["about"] = explain.message(name, who, fields, tls13)
    asked = {m["connection"] for m in told if m["message"] == "CertificateRequest"}
    fresh = {
        m["connection"]
        for m in told
        if m["message"] in ("ServerHello", "ServerKeyExchange") and "key_share" in m["fields"]
    }
    resumed = {m["connection"] for m in told if m["message"] == "ServerHello" and m["fields"].get("resumed")}
    ca = next((e["whose"] for e in timeline if e["event"] == "lab.stolen"), "")  # if it is a CA whose key they have
    connection = dict.fromkeys(PEERS, 1) | {ATTACKER: attack}
    read_early: set[tuple[str, int]] = set()  # who has sent or read early data, and on which connection
    # Whom the certificates are for: without a list of names, the subject says it.
    shown = [m["fields"].get("names") or m["fields"].get("subjects", "").partition(", ")[0]
             for m in told if m["message"] == "Certificate" and m["program"] == "client"]  # fmt: skip
    for e in timeline:
        if e["event"] == "lab.reconnect":
            connection[e["program"]] += 1
        if (e["program"], connection[e["program"]]) == ("server", attack):
            e = {**e, "attacked": ("posing" if by_key else "certificate") if posed else "copy"}
        if attacked:
            e = {**e, "attacked": attacked, "ca": ca}
        if e["event"] == "app.request" and e.get("early"):
            read_early.add((e["program"], connection[e["program"]]))
        if e["event"] == "lab.failed" and (e["program"], connection[e["program"]]) in read_early:
            e = {**e, "read_early": True}
        if e["event"] == "wire.sealed" and any(other["event"] == "lab.stolen" for other in timeline):
            e = {**e, "by_certificate": True}
        if e["event"] == "cert.unchecked":
            e = {**e, "names": shown[0]}  # the server's comes before the client's own
        if e["event"] == "tls.sni" and by_key:
            e = {**e, "by_key": True}
        elif e["event"] == "tls.sni" and connection[e["program"]] in resumed:
            e = {**e, "resumed": True}
        if (
            e["event"] == "tls.session"
            and e["result"] == "unknown"
            and "TLS 1.3" in offered.get(connection[e["program"]], "")
        ):
            e = {**e, "made_up": True}
        # The secrets are told with where they come from, by keys() below.
        if e["event"] not in ("mbedtls.debug", "tls.secret", "wire.record") and "t" in e:
            level = "error" if e["event"] in ("lab.failed", "lab.timeout") else "info"
            fields = {
                k: v
                for k, v in e.items()
                if k not in ("t", "program", "attacked", "read_early", "by_certificate", "ca")
            }
            if e["event"] == "wire.changed":
                fields["details"] = {state: fields.pop(state) for state in ("was", "now")}
            now = connection[e["program"]]
            forgotten = (
                "key" if by_key and now in resumed else "certificate" if now in resumed and now - 1 in asked else ""
            )
            about = explained(e["program"], explain.event, e, tls13, now in asked, forgotten)
            steps.append((e["t"], e["program"], {"level": level, **fields, "about": about}))
    for e in ages(timeline):
        fields = {k: v for k, v in e.items() if k not in ("t", "program", "connection")}
        steps.append((e["t"], e["program"], {"level": "info", **fields, "about": explain.ticket_age(e["off"])}))
    for e in choices(timeline):
        fields = {k: v for k, v in e.items() if k not in ("t", "program", "connection")}
        steps.append((e["t"], e["program"], {"level": "info", **fields, "about": explain.choice(e, tls13)}))
    for e in (k for program in (*PEERS,) for k in keys(timeline, program)):
        fields = {k: v for k, v in e.items() if k not in ("t", "program", "connection")}
        about = explained(
            e["program"], explain.derived, e, tls13, e["connection"] in resumed, by_key, e["connection"] in fresh
        )
        steps.append((e["t"], e["program"], {"level": "info", **fields, "about": about}))
    for e in (r for program in PEERS for r in records(timeline, program)):
        fields = {k: v for k, v in e.items() if k not in ("t", "program", "connection")}
        steps.append(
            (
                e["t"],
                e["program"],
                {"level": "info", **fields, "about": explained(e["program"], explain.record, e, tls13)},
            )
        )
    for _, _, event in steps:
        if event["about"] is None:
            del event["about"]
    return sorted(steps, key=lambda step: step[0])


def write_report(timeline: list[dict], title: str, directory: Path, tls: str | None) -> Path:
    """Writes the journal and the diagram, and returns the diagram's path."""
    steps = story(timeline, tls)
    path, page = directory / "run.db", directory / "handshake.html"
    connected = worked(timeline)
    order = ("client", ATTACKER, "server") if between(timeline) or changed(timeline) else tuple(PEERS)
    programs = [p for p in order if any(e["program"] == p for e in timeline)] or list(PEERS)[:2]
    journal = Journal(path)
    try:
        times = {}
        journal.start_test(title)
        first = steps[0][0] if steps else time.monotonic()
        for program in programs:
            started = journal.append("lifecycle", "dut.started", channel=program, attributes={"run": 1})
            times[started.seq] = first
        times[journal.append("lifecycle", "test.call_started").seq] = first
        for t, program, event in steps:
            times[
                journal.append("message", "log.event", channel=program, direction="inbound", attributes=event).seq
            ] = t
        times[journal.append("lifecycle", "test.call_finished").seq] = steps[-1][0] if steps else first
        journal.finish_test(
            "passed" if connected else "failed",
            (" ".join(dangers(timeline)) if connected else why_not(timeline)) or None,
        )
        run_id = journal.run_id
    finally:
        journal.close()
    since_boot = time.time() - time.monotonic()
    with sqlite3.connect(path) as db:
        db.executemany(
            "UPDATE records SET mono_time = ?, wall_time = ? WHERE run_id = ? AND seq = ?",
            [(t, t + since_boot, run_id, seq) for seq, t in times.items()],
        )
    db.close()
    drawn = sequence.render(for_the_lab(sequence.build(path, title, run_id, directory)), WORDS)
    page.write_text(drawn.replace("</style>", f"{ENDINGS}</style>", 1))
    return page
