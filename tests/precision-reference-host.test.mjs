import {test} from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,readdir,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {extract} from '../src/precision.js'

async function lab(t,program) {
  const root=await mkdtemp(join(tmpdir(),'reference-host-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  await writeFile(join(root,'suite.py'),program)
  const run=async(reply='ok',extra={})=>{
    const rows=[{id:'ref',_binding:{process:true,target:['$topo','node'],...extra},request:{},
      topo:{deployment:'集中式',node:'station'},replies:[reply]}]
    const report=await extract(rows,undefined,fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url)),
      ['--project',root,'--entry','suite.run','--boundary','subprocess.Popen','--vectors','-'])
    return report.samples[0]
  }
  return {run,root}
}

test('interpreter configuration initialized before local modules, independent of platform layout',async t=>{
  const {run}=await lab(t,`import sysconfig, subprocess
from zoneinfo import TZPATH
def run(topo, request):
    assert TZPATH and sysconfig.get_config_var('VERSION')
    return subprocess.check_output(['inventory','list'],text=True)
`)
  const result=await run()
  assert.equal(result.outcome,'ok')
  assert.equal(result.calls[0].command,'inventory list')
})

test('the supervised reference can use disposable files without granting source or system writes',async t=>{
  const {run,root}=await lab(t,`import tempfile, subprocess, pathlib
def run(topo, request):
    with tempfile.TemporaryDirectory() as folder:
        data=pathlib.Path(folder)/"record.txt"
        data.write_text("ready")
        with tempfile.NamedTemporaryFile() as stamp:
            stamp.write(b"ok")
            stamp.flush()
            return subprocess.check_output(["checkout",data.read_text()], text=True)
`)
  assert.equal((await run()).calls[0].command,'checkout ready')
  assert.deepEqual(await readdir(root),['suite.py'])
})

test('denied operations may not be swallowed or disguised as an expected exception',async t=>{
  for(const action of ['open("payload","w")','open("/etc/hosts")','os.mkdir("leak")','socket.create_connection(("127.0.0.1",9))']){
    const {run,root}=await lab(t,`import os, subprocess, socket
def run(topo, request):
    try:
        ${action}
    except Exception:
        pass
    return subprocess.check_output(["checkout","list"],text=True)
`)
    await assert.rejects(run(),/unexpected (read|file write|external I\/O)/)
    assert.deepEqual(await readdir(root),['suite.py'])
  }
})

test('an original exception after a completed rejected process is distinct from a broken fixture',async t=>{
  const {run}=await lab(t,`import subprocess
class DeviceRejected(Exception): pass
def run(topo, request):
    result = subprocess.run(["info","items"],text=True,capture_output=True)
    if result.returncode:
        raise DeviceRejected("failed call")
    return result.stdout
`)
  const sample=await run({stdout:'',exit_code:9})
  assert.equal(sample.outcome,'transport')
  assert.equal(sample.wire.exception.type,'DeviceRejected')
  assert.equal(sample.wire.events[0].exit_code,9)
  assert.equal(sample.wire.events[0].completed,true)
  assert.equal((await run('ready')).outcome,'ok')
  const broken=await lab(t,`import subprocess
def run(topo,request):
    subprocess.run(["info","items"])
    return missing_api()
`)
  await assert.rejects(broken.run({stdout:'',exit_code:9},{errors:{NameError:'transport'}}),/dependency or implementation unavailable/)
})

