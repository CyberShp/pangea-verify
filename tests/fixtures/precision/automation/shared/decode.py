import json

def read_job(text):
    fields = text.strip().split("|")
    if fields[0] != "ACCEPTED":
        raise RuntimeError("rejected")
    return fields[1]

def checked_amount(text, identity, route):
    fields = text.strip().split(";")
    assert fields[0] == identity
    assert fields[1] == route
    return int(fields[2])

def task_id(raw):
    obj = json.loads(raw)
    assert obj["ok"] == True
    return obj["run"]["uuid"]

def completed(raw, uid, wanted):
    payload = json.loads(raw)
    assert payload["uid"] == uid
    assert payload["flow"]["destination"] == wanted
    return int(payload["flow"]["completed"])
