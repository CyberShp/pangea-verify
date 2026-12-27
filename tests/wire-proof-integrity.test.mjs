import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtemp,writeFile,rm,realpath} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {extract} from '../src/precision.js'
import {captureBinding} from '../src/precision-capture-spec.js'
import {validateExternal,certifyExternal} from '../src/precision-proof.js'

const py=fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url))
const cb={callback:true,invoke:{args:['$topo','$request','$wire']},target:['args',0],command:['args',1]}
const processBinding={process:true,target:['$topo','host']}
async function lab(t,source){
  const root=await realpath(await mkdtemp(join(tmpdir(),'external-evidence-')))
  t.after(()=>rm(root,{recursive:true,force:true}))
  await writeFile(join(root,'unit.py'),source)
  const capture=(inputs,analysis)=>extract(inputs,undefined,py,
    ['--project',root,'--entry',analysis.entry,'--boundary',analysis.boundary,'--vectors','-'])
  return async (binding=cb,fields={})=>{
    const entry='unit.run'
    const {terminal}=captureBinding(entry,binding,new Set(['unit.py']))
    const analysis={entry,boundary:terminal}
    const reference=await capture([{id:'evidence',topo:{host:'line'},request:{id:'blue'},replies:['yes'],_binding:binding,...fields}],analysis)
    const audit={}
    const verify=()=>validateExternal(reference.samples,root)
    const certify=()=>certifyExternal({analysis,reference,capture,audit})
    return {sample:reference.samples[0],verify,certify,audit}
  }
}
const callback=body=>'def run(topo,request,send):\n    '+body.split('\n').join('\n    ')+'\n'

test('callback original arguments expose a missing executable; complete parts preserve order and token boundaries',async t=>{
  const run=await lab(t,callback(`tokens=['--key',request['id'],'x y','']
out=send(topo['host'],'supply',tokens)
tokens.clear()
return {'value':out}`))
  const dropped=await run({...cb,command:['args',2]})
  assert.equal(dropped.sample.calls[0].command,"--key blue 'x y' ''")
  assert.deepEqual(dropped.sample.handoff.events[0].args,['line','supply',['--key','blue','x y','']])
  assert.throws(dropped.verify,/unbound callback.*args/)
  await assert.rejects(dropped.certify,/unbound callback/)
  const reverse=await run({...cb,command:{parts:[['args',2],['args',1]]}})
  assert.throws(reverse.verify,/reordered/)
  const ok=await run({...cb,command:{parts:[['args',1],['args',2]],join:'shell'}})
  ok.verify()
  assert.equal(ok.sample.calls[0].command,"supply --key blue 'x y' ''")
  assert.equal(await ok.certify(),1)
  assert.equal(ok.audit.external.assurance,'callback-handoff')
  assert.equal(ok.audit.external.executedExternally,false)
  assert.deepEqual(ok.audit.external.witnesses[0].handoff,ok.sample.handoff)
  assert.equal(ok.audit.external.witnesses[0].wire,undefined)
})

test('callback cannot split argv, repeat slots, hide controls or promote options to commands',async t=>{
  const run=await lab(t,callback("return send(topo['host'],['tool','sub'],privilege='extra')"))
  const split=await run({...cb,command:['args',1,1]})
  assert.throws(split.verify,/split/)
  const duplicate=await run({...cb,command:{parts:[['args',1],['args',1]]}})
  assert.throws(duplicate.verify,/repeated/)
  const ignored=await run()
  assert.throws(ignored.verify,/unbound.*privilege/)
  const forced=await run({...cb,command:{parts:[['args',1],['kwargs','privilege']]}})
  assert.throws(forced.verify,/unsupported.*privilege/)
  const input=await run({...cb,stdin:['kwargs','privilege']})
  assert.throws(input.verify,/ambiguous.*stdin/)
})

test('structured callback payload, keyword roles, raw UTF-8 input and phase survive independent replay',async t=>{
  const run=await lab(t,callback(`return send({'target':topo['host'],'argv':('read','x y')},stage='worker',stdin=b'abc')`))
  const binding={...cb,target:['args',0,'target'],command:['args',0,'argv'],phase:['kwargs','stage'],stdin:['kwargs','stdin']}
  const good=await run(binding)
  good.verify()
  assert.equal(good.sample.calls[0].command,"printf %s abc | read 'x y'")
  assert.deepEqual(good.sample.handoff.events[0].types,[[['args',0,'argv'],'tuple'],[['kwargs','stdin'],'bytes']])
  await good.certify()
  good.sample.handoff.events[0].kwargs.stdin='changed'
  assert.throws(good.verify,/differs/)
})

test('a callback that would replace the project default provider cannot establish the final command',async t=>{
  const run=await lab(t,`import subprocess
def transport(target,words):
    return subprocess.check_output(['actual',target,*words],text=True)
def run(topo,request,send=transport):
    return send(topo['host'],['query',request['id']])
`)
  assert.throws((await run()).verify,/callable default/)
  const actual=await run(processBinding)
  actual.verify()
  assert.deepEqual(actual.sample.wire.events[0].argv,['actual','line','query','blue'])
})

test('empty handoffs and commands falsely selected as the target do not qualify',async t=>{
  const noop=await lab(t,callback("return 'done'"))
  assert.throws((await noop(cb,{replies:[]})).verify,/no callback/)
  const run=await lab(t,callback("return send('unrelated','query')"))
  assert.throws((await run()).verify,/topology/)
})

test('only a byte-for-byte inherited environment and unchanged working directory are portable',async t=>{
  const run=await lab(t,`import os, subprocess
def run(topo,request):
    env=os.environ.copy()
    if request.get('change'):
        env['EXTRA']='mode'
    cwd=request.get('cwd',os.getcwd())
    return subprocess.check_output(['utility','--key','x y'],text=True,cwd=cwd,env=env)
`)
  const copied=await run(processBinding)
  copied.verify()
  assert.equal(copied.sample.wire.events[0].envExplicit,true)
  await copied.certify()
  assert.equal(copied.audit.external.assurance,'os-process-attempt')
  assert.equal(copied.audit.external.deviceVerified,false)
  ;(await run(processBinding,{request:{cwd:'./'}})).verify()
  assert.throws((await run(processBinding,{request:{change:true}})).verify,/environment/)
  for(const cwd of ['','..','missing/..']){
    assert.throws((await run(processBinding,{request:{cwd}})).verify,/working directory/)
  }
})

test('rechecking a process validates raw argv, input, stdio, response and callsite, including shims',async t=>{
  const run=await lab(t,`import shutil,subprocess
def run(topo,request):
    return subprocess.check_output([shutil.which('paper-tool'),"it's",'x y',''],text=True,input='a b')
`)
  const good=await run(processBinding)
  good.verify()
  await good.certify()
  const tamper=(edit,why)=>{
    const s=structuredClone(good.sample)
    edit(s.wire.events[0],s)
    assert.throws(()=>validateExternal([s]),why)
  }
  tamper(e=>{e.argv[1]='changed'},/substitution/)
  tamper(e=>{e.stdio.stdin='inherit'},/stream/)
  tamper(e=>{e.stdin='dropped'},/differs/)
  tamper(e=>{e.stdout='other'},/reply/)
  tamper(e=>{e.sites=[]},/call site/)
  tamper((e,s)=>{s.calls[0].command='truncated'},/differs/)
  tamper((e,s)=>{s.wire.discoveries=[]},/substitution/)
})

test('no completed launch, unsupported child context and swallowed binding failures are not application rejections',async t=>{
  const run=await lab(t,`import subprocess
def run(topo,request):
    try:
        if request.get('extra'):
            subprocess.run(['task'],start_new_session=True)
        elif request.get('wrong'):
            subprocess.run(['task'],unsupported_field=True)
        else:
            subprocess.Popen(['task'])
    except Exception:
        pass
    return {'status':'ok'}
`)
  assert.throws((await run(processBinding)).verify,/did not complete/)
  await assert.rejects(run(processBinding,{request:{extra:true}}),/unsupported child execution context/)
  await assert.rejects(run(processBinding,{request:{wrong:true}}),/unsupported_field/)
})
