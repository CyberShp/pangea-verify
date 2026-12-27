from lab.wire import ssh_exec as transmit

ACTIVE = {}

def initialize(topology, options):
    ACTIVE["site"] = topology
    ACTIVE["options"] = options

def dispatch(node, text):
    return transmit(node, text)

def fabric(command):
    return dispatch(ACTIVE["site"]["switch"], command)
