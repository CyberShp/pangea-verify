from shared.decode import task_id, completed
from lab.session import dispatch as call

class Pool:
    def __init__(self, site):
        self.leader = site["control"]
        self.worker = site["workers"][0]
        self.other = site["workers"][1]
        self.group = site["pool"]

    def inspect(self):
        version = call(self.leader, "gridctl show --release")
        assert version.strip() == "GRID-9"
        node = call(self.worker, f"gridctl status --group {self.group}")
        assert node.strip() == "ONLINE"

    def submit(self, path, duration, lease):
        millis = duration * 1000
        route = path.lower()
        cmd = f"gridctl launch --pool {self.group} --via {self.worker} --path {route} --ttl-ms {millis} --key {lease}"
        return task_id(call(self.leader, cmd))

    def observe(self, job, path):
        a = call(self.worker, f"gridctl query --run {job} --json")
        b = call(self.other, f"gridctl query --run {job} --json")
        left = completed(a, job, path.lower())
        right = completed(b, job, path.lower())
        assert left > 0
        assert right > 0
        return left + right

    def release(self, tag):
        call(self.leader, f"gridctl cancel --key {tag}")
