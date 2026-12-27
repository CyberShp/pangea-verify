from lab.session import ACTIVE, fabric

def validate_fabric():
    port = ACTIVE["site"]["uplink"]
    reply = fabric(f"patchctl show --port {port}")
    items = reply.strip().split("|")
    assert items[0] == port
    assert items[1] == "FREE"

def link():
    port = ACTIVE["site"]["uplink"]
    tag = ACTIVE["options"]["tag"]
    assert fabric(f"patchctl bind --port {port} --lease {tag}").strip() == "BOUND"

def unlink():
    port = ACTIVE["site"]["uplink"]
    tag = ACTIVE["options"]["tag"]
    fabric(f"patchctl unbind --port {port} --lease {tag}")
