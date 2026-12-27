import assert from 'node:assert/strict'
import {randomBytes,randomUUID} from 'node:crypto'
import {mkdtemp,rm,writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import {certifyObservations,compareObserverParser,separateObservations,validateObserverTrace} from '../src/precision-discovery.js'
import {compileFlow} from '../src/precision-flow.js'
import {snapshot} from '../src/precision-source.js'
import {inspectChanges,verifyOwnership} from '../src/precision-faults.js'
import {openJournal,readJournal} from '../src/precision-journal.js'
import {observerSample} from '../src/precision-observer.js'
import {orderedQueries} from '../src/precision-observer-sequence.js'
import {validateExternal} from '../src/precision-proof.js'
import {bindGuard,classifyGuard,validateGuard} from '../src/precision-state.js'
import {extract} from '../src/precision.js'

const target='rack',name="O'Neil A",digest='d'.repeat(64)
const render=text=>text.replaceAll('{request.item}',name)
const parser=[
  'def compute(rows):',
  '    key, mode = rows[1].replace("\\r\\n", "\\n").replace("\\r", "\\n").split("|")',
  '    return {"row.key":key, "mode":mode, "lease":rows[0]}'
].join('\n')
const argv=kind=>['env','LANG=C','meter',kind,'{request.item}']
function proposal(){
  const s={name:'engage',effect:'change',observer:{
    argv:argv('mode'),before:'{request.item}|idle',file:'local.py',entry:'local.inspect_row',
    prepare:[{argv:argv('lease'),before:'vacant',after:'lease7',file:'lease.py'}],
    watch:[{command:'meter users',before:'original-user',file:'neighbors.py'}]},
    state:{after:'{request.item}|engaged',mode:'json',identity:['/row.key'],instance:'lease',parser}}
  const sources=separateObservations({actions:[s]})
  assert.equal(sources.get(s.name).prepare[0].file,'lease.py')
  assert.ok(!JSON.stringify(s).includes('.py'))
  return s
}
async function bind(s=proposal()){
  const sample=observerSample(s,render)
  return bindGuard({s,sample,target,resource:JSON.stringify([target,'row',[name]]),values:new Map(),
    observed:[],registered:[],render,digest})
}
const wire=stdout=>({stdout,exit_code:0,stderr:''})
async function scratch(t){
  const dir=await mkdtemp(join(tmpdir(),'observe-sequence-'))
  t.after(()=>rm(dir,{recursive:true,force:true}))
  return dir
}

test('one real native entry consumes two complete ordered reads across files and preserves argv boundaries',async t=>{
  const dir=await scratch(t),guard=await bind()
  await writeFile(join(dir,'lease.py'),[
    'import os, subprocess',
    'def read(kind, key):',
    '    return subprocess.check_output(["meter", kind, key], text=True, env=dict(os.environ, LANG="C"))'
  ].join('\n'))
  await writeFile(join(dir,'local.py'),[
    'from lease import read',
    'def inspect_row(topo, request):',
    '    receipt = read("lease", request["item"])',
    '    key, mode = read("mode", request["item"]).split("|")',
    '    return {"row.key": key, "mode": mode, "lease": receipt}'
  ].join('\n'))
  const binding={process:true,target:['$topo','host']}
  const inputs=[['vacant',guard.expectBefore],['lease7',guard.after]].map((replies,i)=>({
    id:'sample'+i,request:{item:name},topo:{host:target},_binding:binding,replies}))
  const {samples}=await extract(inputs,undefined,fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url)),
    ['--project',dir,'--entry','local.inspect_row','--boundary','subprocess.Popen','--vectors','-'])
  validateExternal(samples,dir)
  const source=await snapshot(dir,'.',await scratch(t))
  await certify(source,binding)
  const calls=orderedQueries(guard).slice(0,2).map(({command})=>({target,command}))
  assert.equal(calls[0].command,"env LANG=C meter lease 'O'\"'\"'Neil A'")
  for(const [i,s] of samples.entries()){
    assert.deepEqual(s.calls,calls)
    assert.equal(s.outcome,'ok')
    validateObserverTrace(s,binding,calls,inputs[i].replies)
    await compareObserverParser(guard,s)
  }
  const row=samples[1]
  await assert.rejects(compareObserverParser({...guard,parser:parser.replace('rows[0]','"vacant"')},row),/differs/)
  for(const change of [s=>s.calls.reverse(),s=>s.wire.events.splice(0,1),s=>s.wire.events[0].portableArgv[1]='mode',
    s=>s.wire.events[0].env.LANG='POSIX',s=>s.wire.events[0].stdout='borrowed',s=>s.replies.splice(0,1)]){
    const copy=structuredClone(row)
    change(copy)
    assert.throws(()=>validateObserverTrace(copy,binding,calls,inputs[1].replies))
  }
})

// Capture the same native entry through the candidate compiler, isolated
// worker, action ledger and source certification; only CLI replies are faked.
async function certify(source,binding){
  const reason='Original source reads the reservation before the corresponding meter state.'
  const s={...proposal(),target:'topo.host',max:1,after:['start'],finish:true,
    argv:argv('engage'),undoArgv:argv('release'),params:{'request.item':{type:'label'}}}
  s.observer={argv:argv('mode'),before:'{request.item}|idle',entry:'local.inspect_row',file:'local.py',
    reason,excerpt:'read("mode", request["item"])',prepare:[{argv:argv('lease'),before:'vacant',after:'lease7',
      reason,excerpt:'subprocess.check_output(["meter", kind, key]',file:'lease.py'}]}
  const proposalData={actions:[s],flow:'def run(topo, request, act):\n    return {"ack":act("engage")}'}
  const sources=separateObservations(proposalData)
  const plan=compileFlow(proposalData,'集中式')
  const reference={samples:['A23','B46'].map(item=>({id:item,request:{item},outcome:'ok',
    topo:{host:target,deployment:'集中式'},replies:['ok','ok'],
    calls:['engage','release'].map(verb=>({target,command:'env LANG=C meter '+verb+' '+item}))}))}
  const audit={},analysis={entry:'local.write',files:{}}
  const tools=[...source.files.keys()].map(file=>({file,tool:'read',status:'completed'}))
  const bind=async({entry})=>({entry,boundary:'subprocess.Popen',files:{'local.py':await source.digest('local.py')}})
  const replay=async(inputs,origin)=>{
    const result=await extract(inputs,undefined,fileURLToPath(new URL('../tools/precision_capture.py',import.meta.url)),
      ['--project',source.base,'--entry',origin.entry,'--boundary',origin.boundary,'--vectors','-'])
    validateExternal(result.samples,source.base)
    return result
  }
  const parameters={plan,sources,reference,analysis,source,tools,bind,replay,audit,boundary:binding}
  assert.equal(await certifyObservations(parameters),1)
  assert.equal(analysis.files['lease.py'],await source.digest('lease.py'))
  assert.equal(audit.observations[0].prepare[0].file,'lease.py')
  assert.ok(audit.observations[0].parserTrials.length>4)
  await assert.rejects(certifyObservations({...parameters,tools:tools.filter(t=>t.file!=='lease.py')}),/original query/)
}

test('review has to describe every precursor and the same pre and post replies',async()=>{
  const guard=await bind()
  const seed={calls:[{target,command:'write'},{target,command:'release'}],replies:['','']}
  const registrations=new Map([[0,{target,command:'release',guard}]])
  const witness={at:0,command:guard.probe,before:guard.expectBefore,after:guard.after,
    prepare:[{command:guard.watch[0].command,before:'vacant',after:'lease7'}],
    watch:[{command:'meter users',before:'original-user'}]}
  const verify=row=>inspectChanges({seed,sends:[proposal()],registrations},digest,{extraObservations:[row]})
  const records=await verify(witness),history=[]
  assert.equal(records.length,1)
  await verifyOwnership([{seed,records}],history,{requireObservedEffect:true})
  const seen=history[0].cases
  assert.equal(seen.find(c=>c.kind==='lost-applied').sent,1)
  assert.equal(seen.find(c=>c.kind==='shared').sent,0)
  assert.ok(seen.every(c=>c.probes[0]===guard.watch[0].command))
  assert.throws(()=>verify({...witness,prepare:[]}),/sequence/)
  assert.throws(()=>verify({...witness,prepare:[{...witness.prepare[0],after:'lease9'}]}),/sequence/)
  assert.throws(()=>verify({...witness,watch:[]}),/coverage/)
  assert.throws(()=>validateGuard({...guard,argv:['sh','-c','meter']}))
  assert.throws(()=>validateGuard({...guard,argv:[...guard.argv,name]}))
})

test('mixed snapshots, failed reads and existing users never authorize rollback',async()=>{
  const g=await bind()
  const state=(first,last=g.after,who='original-user')=>classifyGuard(g,wire(last),[first,wire(who)])
  assert.equal(await state(wire('vacant'),g.expectBefore),'before')
  assert.equal(await state(wire('lease7')),'owned')
  assert.equal(await state(wire('lease7'),g.expectBefore),'foreign')
  assert.equal(await state(wire('vacant')),'foreign')
  assert.equal(await state({...wire('lease7'),stdout_truncated:true}),'unknown')
  assert.equal(await state(null),'unknown')
  assert.equal(await state(wire('lease7'),g.after,'new-user'),'foreign')
  assert.equal(await state(wire('lease8')),'foreign')
  assert.throws(()=>validateGuard({...g,volatile:['/lease']}),/overlapping/)
  const aliases=proposal()
  aliases.observer.prepare[0].after='{request.item}'
  await assert.rejects(bind(aliases),/Instance must differ/)
})

async function host(t){
  const dir=await mkdtemp(join(tmpdir(),'observe-journal-')),sessionId=randomUUID(),key=randomBytes(32)
  const guard=await bind(),undo={target,command:'release',guard}
  const state={busy:false,borrowed:false,truncated:false,undos:0,commands:[]}
  const config={dir,lockDir:join(dir,'locks'),key,sessionId,requireObservedEffect:true,
    topology:{id:sessionId,nodes:{[target]:{id:target,ssh:{ip:sessionId+'.invalid'}}}},exclusive:new Set([target]),
    async exec(device,command,opts){
      assert.equal(device,target)
      state.commands.push(command)
      const info={target,command,command_id:randomUUID(),success:true}
      if(command===undo.command){
        assert.equal(opts.phaseLabel,'cleanup')
        state.undos++
        state.busy=false
        return {...info,...wire('')}
      }
      assert.equal(opts.safetyPhase,'probe_readonly')
      if(command===guard.probe)return {...info,...wire(state.busy?guard.after:guard.expectBefore)}
      if(command===guard.watch[0].command)return {...info,...wire(state.busy?'lease7':'vacant'),stdout_truncated:state.truncated}
      assert.equal(command,'meter users')
      return {...info,...wire(state.borrowed?'another-user':'original-user')}
    }}
  let journal=openJournal(config)
  t.after(async()=>{try{await journal.close()}finally{await rm(dir,{recursive:true,force:true})}})
  const load=()=>readJournal(dir,sessionId,key)
  const reopen=async()=>{
    await journal.close()
    const loaded=await load()
    journal=openJournal({...config,loaded})
    const [item]=await journal.resume(digest)
    return {journal,item}
  }
  return {state,config,journal,reopen,undo,load}
}

test('a signed intent without a write receipt can resume and undo only after checking the whole sequence',async t=>{
  const {state,config,journal,reopen,undo,load}=await host(t)
  const forbidden=openJournal({...config,exclusive:new Set()})
  await assert.rejects(forbidden.begin(undo,'write'),/独占/)
  await forbidden.close()
  const id=await journal.begin(undo,'write')
  state.busy=true
  const resumed=await reopen()
  assert.equal(resumed.journal.postReceipt(id),undefined)
  assert.ok((await resumed.journal.restore(resumed.item)).ok)
  assert.ok((await resumed.journal.restore(resumed.item)).ok)
  assert.equal(state.undos,1)
  const batch=orderedQueries(undo.guard).map(q=>q.command)
  assert.deepEqual(state.commands,[...batch,...batch,'release',...batch])
  assert.deepEqual((await load()).entries[0].checks.map(q=>q.when),['baseline','resume','verify'])
})
test('a user arriving during a lost receipt blocks compensation even on a later clean read',async t=>{
  const {state,journal,reopen,undo}=await host(t)
  await journal.begin(undo,'write')
  state.busy=state.borrowed=true
  const first=await reopen()
  assert.equal((await first.journal.restore(first.item)).state,'foreign')
  state.borrowed=false
  const again=await reopen()
  assert.equal((await again.journal.restore(again.item)).state,'foreign')
  assert.equal(state.undos,0)
})
test('a nonzero write exposes one complete post-read only, never a partial or persisted one',async t=>{
  for(const truncated of [false,true]){
    const {state,journal,reopen,undo,load}=await host(t)
    const id=await journal.begin(undo,'write')
    state.truncated=truncated
    assert.equal(await journal.after(id,{...wire(''),exit_code:5,success:false}),'unknown')
    const reply=journal.postReceipt(id)
    if(truncated)assert.equal(reply,undefined)
    else{
      assert.equal(reply.command,undo.guard.probe)
      assert.equal(reply.stdout,undo.guard.expectBefore)
      assert.equal(reply.command_id,(await load()).entries[0].checks.at(-1).ids[1])
    }
    assert.equal(journal.postReceipt(id),undefined)
    assert.equal((await reopen()).journal.postReceipt(id),undefined)
  }
})
