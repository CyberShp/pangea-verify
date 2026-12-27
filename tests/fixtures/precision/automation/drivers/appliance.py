from lab.session import dispatch
from shared.decode import read_job, checked_amount

class Pair:
    def __init__(self, site):
        self.head = site["primary"]
        self.peer = site["peer"]
        self.port = site["port"]

    def inspect(self):
        raw = dispatch(self.head, "pairctl show --version")
        assert raw.strip() == "PAIR-6"
        state = dispatch(self.head, f"pairctl get --port {self.port}")
        assert state.strip() == "READY"

    def submit(self, path, duration, lease):
        cmd = f"pairctl start --peer {self.peer} --port {self.port} --route {path} --seconds {duration} --lease {lease}"
        return read_job(dispatch(self.head, cmd))

    def observe(self, job, path):
        response = dispatch(self.peer, f"pairctl query --job {job}")
        return checked_amount(response, job, path)

    def release(self, tag):
        dispatch(self.head, f"pairctl stop --lease {tag}")
