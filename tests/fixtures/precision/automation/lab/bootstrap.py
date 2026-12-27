from drivers.appliance import Pair
from drivers.cluster import Pool
from lab.session import ACTIVE, initialize

BACKENDS = {"集中式": Pair, "分布式": Pool}

def setup(topo, options):
    initialize(topo, options)
    driver_type = BACKENDS[ACTIVE["site"]["deployment"]]
    ACTIVE["driver"] = driver_type(ACTIVE["site"])
