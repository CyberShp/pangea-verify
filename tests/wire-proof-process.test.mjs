import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import path from 'node:path'
import {fileURLToPath} from 'node:url'

const tool=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const binding={process:true,target:['$topo','host']}
async function project(t,files) {
  const root=await mkdtemp(path.join(tmpdir(),'wire-proof-'))
  t.after(()=>rm(root,{recursive:true,force:true}))
  for(const [file,source] of Object.entries(files)){
    await mkdir(path.dirname(path.join(root,file)),{recursive:true})
    await writeFile(path.join(root,file),source)
  }
  return (sample={},entry='app.run',terminal='subprocess.Popen')=>{
    const input=JSON.stringify([{id:'sample',request:{item:'a b'},topo:{host:'test'},_binding:binding,replies:[''],...sample}])
    return JSON.parse(execFileSync(process.env.PANGEA_PYTHON||'python3',
      ['-I','-B','-S','-X','utf8',tool,'--project',root,'--entry',entry,'--boundary',terminal,'--vectors','-'],
      {input,encoding:'utf8',stdio:'pipe',env:{...process.env,WIRE_TEST_SECRET:'never inherit'}})).samples[0]
  }
}

test('under an agreed wrapper, snapshot captures real expansion, PATH resolution and response semantics',async t=>{
  const run=await project(t,{
    'src/app.py':`from lib import send
def run(topo,request):
    return send(topo['host'],request['item'])
`,
    'src/lib.py':`import os, subprocess, shutil
def send(target, token):
    tool=shutil.which('lookup-' + token[0])
    assert tool and os.access(tool,os.X_OK)
    value=subprocess.check_output([tool,'--key',token,''],input=b'row 1',cwd='.',env={'X':'2'})
    return {'raw':value.decode()}
`})
  const legacy={root:'src',module:'lib',path:'send',target:['target'],command:['token']}
  const result=run({_wire:{variant:'first'},_binding:legacy,replies:['ok\r\n']},'app.run','lib.send')
  assert.equal(result.outcome,'ok')
  assert.deepEqual(result.result,{raw:'ok\r\n'})
  const {wire}=result
  assert.equal(wire.incomplete,false)
  assert.deepEqual(wire.discoveries,['lookup-a'])
  assert.equal(wire.count,1)
  const [event]=wire.events
  assert.deepEqual(event.boundaries,['lib.send'])
  assert.deepEqual(event.argv,[path.join(wire.path,'lookup-a'),'--key','a b',''])
  assert.deepEqual(event.portableArgv,['lookup-a','--key','a b',''])
  assert.equal(event.resolution.kind,'shim')
  assert.equal(event.stdin,'row 1')
  assert.equal(event.cwd,'.')
  assert.deepEqual(event.env,{X:'2'})
  assert.deepEqual(result.calls,[{target:'test',command:"printf %s 'row 1' | lookup-a --key 'a b' ''"}])
  assert.deepEqual(result.trace,[[['src/lib.py',5],['src/app.py',3]]])
  assert.deepEqual(Object.keys(result.files).sort(),['src/app.py','src/lib.py'])
  const other=run({_wire:{variant:'second'},_binding:legacy},'app.run','lib.send')
  assert.notEqual(other.wire.path,wire.path)
  assert.deepEqual(other.calls,result.calls)
})

test('run and check_call retain Python exceptions, masking, encoding and stderr rules',async t=>{
  const run=await project(t,{'app.py':`import subprocess
def run(topo,request):
    a=subprocess.run(['one'],capture_output=True,text=True,input='')
    assert isinstance(a, subprocess.CompletedProcess)
    assert a.stdout=='yes\\n' and a.stderr=='err' and a.returncode==9
    try:
        subprocess.check_call(['two'])
    except subprocess.CalledProcessError as err:
        assert err.returncode==3 and err.output is None
    else:
        raise AssertionError('check_call did not reject')
    assert subprocess.check_output(['three'],stderr=subprocess.STDOUT)==b'outerr'
    subprocess.run(['four'],check=True,capture_output=True)
`})
  const replies=[{exit_code:9,stdout:'yes\r\n',stderr:'err'},{exit_code:3,stdout:'ignored'},
    {stdout:'out',stderr:'err'},{exit_code:8,stdout:'out',stderr:'err'}]
  const result=run({replies})
  assert.equal(result.outcome,'transport')
  assert.equal(result.wire.exception.type,'CalledProcessError')
  assert.equal(result.wire.exception.returncode,8)
  assert.deepEqual(result.wire.events.map(e=>e.exception?.returncode),[undefined,3,undefined,8])
  assert.deepEqual(result.wire.events.map(e=>e.stdin),['',null,null,null])
  assert.equal(result.wire.events[0].stdout,'yes\r\n')
  assert.deepEqual(result.wire.events[0].env,{PATH:result.wire.path})
  assert.equal(result.wire.events[0].cwd,result.wire.root)
  assert.equal(run({replies,_binding:{...binding,errors:{CalledProcessError:'condition'}}}).outcome,'condition')
})

test('one constructor instance, use in order, cleanup in reverse on failure, no cleanup on failed acquisition',async t=>{
  const run=await project(t,{'app.py':`from subprocess import check_call,check_output
class Resource:
    def __init__(self,name):
        self.name=name
    def acquire(self,value):
        self.value=value
        check_call(['acquire',self.name,value])
    def query(self):
        return {'result':check_output(['query',self.value],text=True)}
    def release(self,key):
        check_call(['release',key,self.value])
`})
  const _binding={...binding,entryModule:'app',init:{args:['shared']},invoke:{args:[{$path:['$request','item']}]},
    lifecycle:{use:[{method:'query'}],cleanup:['a','b'].map(key=>({method:'release',invoke:{args:[key]}}))}}
  const capture=(replies,extra={})=>run({_binding,replies,...extra},'app.Resource.acquire')
  const ok=capture(['','yes','',''])
  assert.deepEqual(ok.result,{result:'yes'})
  assert.deepEqual(ok.phases,['worker','worker','cleanup','cleanup'])
  assert.deepEqual(ok.calls.map(c=>c.command),["acquire shared 'a b'","query 'a b'","release b 'a b'","release a 'a b'"])
  const refusal={exit_code:7,stdout:'',stderr:'failure'}
  const acquire=capture([refusal])
  assert.equal(acquire.outcome,'transport')
  assert.equal(acquire.wire.count,1)
  const query=capture(['',refusal,'',''])
  assert.equal(query.outcome,'transport')
  assert.deepEqual(query.calls,ok.calls)
  const cleanup=capture(['','value',refusal,''])
  assert.equal(cleanup.outcome,'recovery')
  assert.deepEqual(cleanup.calls,ok.calls)
})

test('no simulated terminal proof from a pure helper, incomplete evidence is marked',async t=>{
  const run=await project(t,{'app.py':`def empty(target, command):
    return 'done'
def run(topo, request):
    return empty(topo['host'],request['item'])
`})
  const result=run({_binding:{module:'app',path:'empty',target:['target'],command:['command']},
    _wire:true},'app.run','app.empty')
  assert.equal(result.wire.count,0)
  assert.equal(result.wire.incomplete,true)
  assert.match(result.wire.reason,/no subprocess/)
  assert.deepEqual(result.calls,[])
})

test('silently catching a blocked external launch still breaks capture',async t=>{
  const run=await project(t,{'app.py':`import os
def run(topo,request):
    try:
        os.system('blocked')
    except PermissionError:
        pass
`})
  assert.throws(()=>run({replies:[]}),/unexpected external I\/O/)
})

test('native finally and recovery replies match complete cleanup command, including stdin',async t=>{
  const run=await project(t,{'app.py':`import subprocess
def release():
    result=subprocess.run(['release'],input='drop',text=True,capture_output=True,check=True)
    assert result.stdout=='released'
def run(topo,request):
    try:
        subprocess.check_call(['work'])
        subprocess.check_call(['never'])
    finally:
        release()
`})
  const failed={stdout:'',stderr:'denied',exit_code:9}
  const result=run({_binding:{...binding,cleanupFrames:['release']},_experiment:true,replies:[failed,'not used','released'],
    _recovery:[{target:'test',command:'release',reply:failed},{target:'test',command:'printf %s drop | release',reply:'released'}]})
  assert.equal(result.outcome,'transport')
  assert.equal(result.wire.exception.returncode,9)
  assert.deepEqual(result.phases,['worker','cleanup'])
  assert.deepEqual(result.replies,[failed,'released'])
  assert.equal(result.wire.events[1].stdout,'released')
  assert.equal(result.wire.events[1].stdin,'drop')
  assert.equal(run({_binding:{...binding,cleanupFrames:['release']},replies:['','',failed]}).outcome,'recovery')
})

test('direct Popen captures explicit close, multiple writes and binary input without flattening',async t=>{
  const run=await project(t,{'app.py':`from subprocess import Popen, PIPE
def run(topo,request):
    with Popen(['/opt/absolute',''],stdin=PIPE,stdout=PIPE) as p:
        p.stdin.write(bytes([195]))
        if request.get('complete'):
            p.stdin.write(bytes([169]))
        p.stdin.close()
        line=p.stdout.readline()
        return {'code':p.wait(),'line':line.decode()}
`})
  const result=run({request:{complete:true},replies:['hello\n']})
  assert.deepEqual(result.result,{line:'hello\n',code:0})
  const [event]=result.wire.events
  assert.equal(event.stdin,'é')
  assert.equal(event.resolution.kind,'explicit')
  assert.deepEqual(event.portableArgv,['/opt/absolute',''])
  assert.deepEqual(event.stdio,{stdin:'pipe',stdout:'pipe',stderr:'inherit'})
  assert.equal(result.wire.incomplete,false)
  const binary=run({request:{}})
  assert.equal(binary.wire.incomplete,true)
  assert.equal(binary.wire.events[0].stdinBase64,'ww==')
})

test('legacy fixture may supply infrastructure, but local dependency and constructor run to Popen',async t=>{
  const run=await project(t,{
    'pkg/__init__.py':'',
    'pkg/app.py':`from .dependency import send
from unavailable import LOG
class Job:
    def __init__(self, prefix):
        self.prefix=prefix
    def transport(self, value):
        LOG.info('trace')
        return send(self.prefix, value)
    def run(self, value):
        return {'body':self.transport(value)}
`,
    'pkg/dependency.py':`import subprocess
def send(prefix,value):
    return subprocess.check_output(['send',prefix,value],text=True)
`})
  const _binding={entryModule:'pkg.app',adapter:{globals:{LOG:'$logger'}},init:{args:['start']},
    invoke:{args:[{$path:['$request','item']}]},path:'transport',command:['args',0],target:['$topo','host']}
  const result=run({_wire:true,_binding,replies:['read']},'pkg.app.Job.run','pkg.app.Job.transport')
  assert.deepEqual(result.result,{body:'read'})
  assert.deepEqual(result.wire.events[0].boundaries,['pkg.app.Job.transport'])
  assert.deepEqual(result.wire.events[0].argv,['send','start','a b'])
  assert.ok(result.files['pkg/dependency.py'])
})

test('an extra final process is visible even when wrapper-based replies are too short',async t=>{
  const run=await project(t,{'app.py':`import subprocess
def prepare(target, command):
    subprocess.check_call(['resolve',target])
    return subprocess.check_output(['perform',command],text=True)
def run(topo,request):
    return prepare(topo['host'],request['item'])
`})
  const result=run({_binding:{module:'app',path:'prepare',target:['target'],command:['command']},
    _wire:true},'app.run','app.prepare')
  assert.equal(result.wire.incomplete,true)
  assert.equal(result.wire.count,2)
  assert.deepEqual(result.wire.events.map(e=>e.boundaries),[['app.prepare'],['app.prepare']])
  assert.deepEqual(result.calls.map(c=>c.command),['resolve test',"perform 'a b'"])
})

test('loaded boundary aliases are traced and bytes results remain explicitly inadmissible',async t=>{
  const run=await project(t,{'app.py':`from actual import dispatch as send
def run(topo,request):
    return send(topo['host'],request['item'])
`,
    'actual.py':`from subprocess import check_output
def dispatch(target,value):
    return check_output(['wrapped',target,value])
`})
  const result=run({_wire:true,_binding:{module:'app',path:'send',target:['target'],command:['value']}},
    'app.run','app.send')
  assert.deepEqual(result.wire.boundaryEvents,{'app.send':[0]})
  assert.deepEqual(result.calls,[{target:'test',command:"wrapped test 'a b'"}])
  assert.equal(result.wire.incomplete,true)
  assert.match(result.wire.reason,/not JSON: bytes/)
})

test('a successful process binding cannot attest a source with zero launches',async t=>{
  const run=await project(t,{'app.py':`def run(topo,request):
    return {'result':True}
`})
  const result=run({replies:[]})
  assert.equal(result.wire.count,0)
  assert.equal(result.wire.incomplete,true)
  assert.deepEqual(result.calls,[])
})

test('legacy interception remains available for investigation in its own mode',async t=>{
  const run=await project(t,{'app.py':`def send(target, command):
    raise AssertionError('legacy stub required')
def run(topo,request):
    return send(topo['host'],request['item'])
`})
  const result=run({_binding:{module:'app',path:'send',target:['target'],command:['command']},replies:['ok']},
    'app.run','app.send')
  assert.equal(result.result,'ok')
  assert.equal(result.wire,undefined)
  assert.deepEqual(result.calls,[{target:'test',command:'a b'}])
})

test('launching a helper while importing or constructing is not evidence for a no-op entry',async t=>{
  const run=await project(t,{'app.py':`from subprocess import check_call
check_call(['import-only'])
class Job:
    def __init__(self):
        check_call(['constructor-only'])
    def run(self,topo,request):
        if request.get('work'):
            check_call(['from-entry'])
        return {'ready':True}
`})
  const _binding={...binding,entryModule:'app'}
  const result=run({_binding,replies:['','']},'app.Job.run')
  assert.equal(result.wire.count,2)
  assert.equal(result.wire.incomplete,true)
  assert.match(result.wire.reason,/no worker process/)
  const actual=run({_binding,replies:['','',''],request:{work:true}},'app.Job.run')
  assert.equal(actual.wire.incomplete,false)
  assert.deepEqual(actual.wire.events.slice(0,2).map(e=>e.invocation),[null,null])
  assert.match(actual.wire.events[2].invocation,/run$/)
})
