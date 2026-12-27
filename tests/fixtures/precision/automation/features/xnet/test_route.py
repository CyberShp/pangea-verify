from lab.bootstrap import setup
from lab.session import ACTIVE
from shared.ports import validate_fabric, link, unlink

def test_switch(topo, request):
    setup(topo, request)
    driver = ACTIVE["driver"]
    path = request["route"].upper()
    seconds = int(request["seconds"])
    tag = ACTIVE["options"]["tag"]
    assert seconds > 0
    assert seconds <= 60
    driver.inspect()
    validate_fabric()
    try:
        link()
        job_id = driver.submit(path, seconds, tag)
        count = driver.observe(job_id, path)
        assert count >= request["minimum"]
        return {"job": job_id, "completed": count, "path": path}
    finally:
        driver.release(tag)
        unlink()
