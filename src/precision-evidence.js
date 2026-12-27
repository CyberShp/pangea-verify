// Verify recorded inputs independently of the author's selectors. A callback
// establishes only the handoff, whereas Popen establishes a launch attempt.
import {isDeepStrictEqual as same} from 'node:util'
import path from 'node:path'
import {createHash} from 'node:crypto'
import {realpathSync} from 'node:fs'
import {wire} from './precision-reply.js'
import {originalRecord,setupRecord} from './precision-transcript.js'
import {processTokens,isSafeTool} from './precision-argv.js'

const need=(ok,why)=>{if(!ok)throw Error('External evidence: '+why)}
const text=x=>typeof x==='string'&&!x.includes('\0')
const quote=x=>/^[A-Za-z0-9_@%+=:,./-]+$/.test(x)?x:"'"+x.replaceAll("'","'\"'\"'")+"'"
function command(argv,stdin=null){
  need(Array.isArray(argv)&&argv.length&&argv[0]&&argv.every(text),'incomplete argv')
  return withInput(argv.map(quote).join(' '),stdin)
}
function withInput(cmd,input){
  need(text(cmd)&&cmd&&(input===null||text(input)),'invalid command or stdin')
  return input===null?cmd:'printf %s '+quote(input)+' | '+cmd
}
function sameReply(event,reply){
  return same({stdout:event.stdout,stderr:event.stderr,exit_code:event.exit_code},wire(reply))
}
function contains(data,value){
  return data===value||Boolean(data&&typeof data==='object'&&Object.values(data).some(x=>contains(x,value)))
}
function anchored(s,e,i){
  need(e.index===i&&e.sites?.length&&same(e.sites,s.trace?.[i])&&
    e.sites.every(([file,line])=>Object.hasOwn(s.files,file)&&Number.isSafeInteger(line)&&line>0),
    'missing original call site at '+i)
  need(e.phase===(s.phases?.[i]??null)&&[null,'worker','cleanup'].includes(e.phase),'ambiguous phase at '+i)
}

function argumentSlots(event){
  const slots=new Map()
  function collect(value,p){
    // Record envelopes may contain nested named fields. Lists/tuples are
    // indivisible: selecting a slice would lose the original argument shape.
    if(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length){
      for(const [key,child] of Object.entries(value))collect(child,[...p,key])
    }else slots.set(JSON.stringify(p),{value,p,index:slots.size})
  }
  event.args.forEach((v,i)=>collect(v,['args',i]))
  for(const [k,v] of Object.entries(event.kwargs))collect(v,['kwargs',k])
  return slots
}

function callbackCommand(s,e,i){
  const spec=s._binding
  need(!e.unsupported&&Array.isArray(e.args)&&e.kwargs&&typeof e.kwargs==='object'&&
    !Array.isArray(e.kwargs)&&Array.isArray(e.types),e.unsupported||'missing original callback arguments')
  const slots=argumentSlots(e)
  const take=(p,role)=>{
    const key=JSON.stringify(p), slot=slots.get(key)
    need(slot,'missing, split or repeated callback '+role+' '+key)
    slots.delete(key)
    const k=p.at(-1)
    slot.name=typeof k==='string'?k.toLowerCase().replaceAll('_',''):null
    return slot
  }
  const target=take(spec.target,'target')
  need(text(target.value)&&target.value&&contains(s.topo,target.value),'callback target must be a value from the topology')
  const joined=!Array.isArray(spec.command)
  const parts=joined?spec.command.parts:[spec.command]
  need(!spec.observe&&(!joined||[' ','shell'].includes(spec.command.join??' ')),
    'callback cannot invent an observation command or concatenate fragments')
  const fields=parts.map(p=>take(p,'command'))
  const program=/^(program|tool|binary|bin|exe|executable)$/
  const tokens=/^(args|argv|arguments|params|tokens|cmd|command|cmdline|commandline|words|cli|commandargs)$/
  need(!target.name||!program.test(target.name)&&!tokens.test(target.name),'ambiguous callback target role')
  for(const [n,field] of fields.entries()){
    if(field.name){
      // A named control such as cwd or privilege cannot be turned into
      // another argument by merely appending it to command.parts.
      need(tokens.test(field.name)||program.test(field.name)&&n===0&&text(field.value)&&field.value,
        'unsupported or misplaced callback command field '+field.name)
    }
    if(n){
      const namedPair=fields.length===2&&program.test(fields[0].name)&&tokens.test(field.name)
      need(namedPair||fields[n-1].index<field.index,'reordered callback command fields')
    }
  }
  const sideChannel=(p,role,names)=>{
    const slot=take(p,role)
    need(slot.name?names.test(slot.name):fields.every(f=>f.index<slot.index),
      'ambiguous callback '+role+' role')
    return slot.value
  }
  if(spec.phase)need(sideChannel(spec.phase,'phase',/^(phase|stage)$/)===e.phase,'wrong callback phase')
  else need(e.phase===null,'unbound callback phase')
  let stdin=null
  if(spec.stdin&&!(spec.stdin[0]==='kwargs'&&spec.stdin.length===2&&!Object.hasOwn(e.kwargs,spec.stdin[1]))){
    stdin=sideChannel(spec.stdin,'stdin',/^(stdin|input|standardinput|processinput)$/)
  }
  need(!slots.size,'unbound callback arguments or controls '+[...slots.keys()].join(', ').slice(0,350))
  const raw=fields[0]?.value
  const rendered=!joined&&text(raw)?withInput(raw,stdin):command(fields.flatMap(f=>f.value),stdin)
  need(same(s.calls[i],{target:target.value,command:rendered}),'callback handoff differs from the reported call at '+i)
}

export function validateHandoff(s){
  const h=s.handoff
  need(!s.wire&&h?.version===1&&h.terminal?.endsWith('.callback')&&
    Array.isArray(h.events)&&h.events.length===s.calls.length,'missing callback handoff')
  need(h.overrides?.length===0,'callback replaces a callable default. Capture the original with process:true')
  need(h.events.length||['condition','parse'].includes(s.outcome),'no callback handoff from the original entry')
  for(const [i,e] of h.events.entries()){
    anchored(s,e,i)
    need(e.invoking&&sameReply(e.reply,s.replies[i]),'incomplete callback evidence at '+i)
    callbackCommand(s,e,i)
  }
}

export function processArgv(wire,event) {
  const path=event.env?.PATH
  need(event.parentEnvUnchanged&&text(path)&&path===wire.path,'changed environment requires a portable target binding')
  const argv=processTokens(event)
  need(argv.length===event.portableArgv.length||event.envExplicit&&isSafeTool(event.portableArgv[0]),
    'invalid program with locale environment')
  return argv
}

function validatePreparation(s){
  const {setup,receiverSource,stages,events}=s.wire
  const code=s._binding?.prepare
  const original=x=>x&&text(x.file)&&Object.hasOwn(s.files,x.file)
  if(code!==undefined||setup!==undefined){
    need(text(code)&&setup?.digest===createHash('sha256').update(code).digest('hex')&&
      Array.isArray(setup.imports)&&setup.imports.every(x=>original(x)&&text(x.module))&&
      Array.isArray(setup.calls)&&setup.calls.length<=32&&setup.calls.every(x=>original(x)&&text(x.name)&&
        (x.role==='construct'||x.role==='initialize'&&Number.isSafeInteger(x.line)&&x.line>0)),
      'missing project preparation provenance')
  }
  if(receiverSource)need(original(receiverSource)&&text(receiverSource.class)&&!s._binding?.init&&
    (receiverSource.kind==='shared'||receiverSource.kind==='prepared'&&setup),'unverified original receiver')
  if(setup||receiverSource){
    need(stages?.length&&original(stages[0])&&events.every(e=>e.invocation&&
      stages[e.invocationIndex]?.name===e.invocation.split('.').at(-1)),
      'operation outside the prepared native invocation')
  }
}

export function validateProcess(s,sourceRoot,recordOnly=false){
  const w=s.wire
  need(w?.version===1&&w.terminal==='subprocess.Popen'&&Array.isArray(w.events)&&!w.incomplete&&
    w.count===s.calls.length&&w.events.length===w.count,'no complete process trace for '+s.id+' '+
    (w?.reason||'')+' '+JSON.stringify(s.calls)?.slice(0,650))
  if(setupRecord(s))need(recordOnly,'private workspace effects require an inert process record')
  need(w.count||['condition','parse'].includes(s.outcome),'no process for '+s.outcome+' outcome')
  if(sourceRoot)need(w.root===sourceRoot||w.root===realpathSync(sourceRoot),'wrong original project root')
  need(s.outcome!=='ok'||w.events.some(e=>e.invocation&&e.phase==='worker'),'no process from a worker invocation')
  for(const [i,e] of w.events.entries()){
    anchored(s,e,i)
    need(e.completed&&sameReply(e,s.replies[i]),'process did not complete or reply changed at '+i)
    need(e.shell===false&&Array.isArray(e.argv)&&e.argv.length&&e.argv.every(text)&&Array.isArray(e.portableArgv)&&
      e.portableArgv.length===e.argv.length,'unsupported shell dispatch or missing argument evidence')
    const resolved=e.resolution
    need(same(e.argv.slice(1),e.portableArgv.slice(1))&&(e.argv[0]===e.portableArgv[0]||
      resolved?.kind==='shim'&&e.argv[0]===resolved.path&&e.portableArgv[0]===resolved.tool&&
      w.discoveries.includes(resolved.tool)&&resolved.path===path.join(w.path,resolved.tool)),
      'unproven executable substitution')
    need(e.executable===e.argv[0],'an executable override is not portable')
    need(w.root&&text(e.cwd)&&e.cwd&&(recordOnly?originalRecord(w,e):e.cwdResolved===w.root&&path.resolve(w.root,e.cwd)===w.root),
      'specific working directory has no verified runtime mapping. Only fixed project directories can use the transcript channel')
    const tokens=processArgv(w,e)
    const io=e.stdio
    need(io&&['inherit','pipe','null'].includes(io.stdin)&&['inherit','pipe','null'].includes(io.stdout)&&
      ['inherit','pipe','null','stdout'].includes(io.stderr)&&(io.stdin==='pipe'?text(e.stdin):e.stdin===null),
      'unsupported process stream binding')
    need(s.calls[i].command===command(tokens,e.stdin),'reported command differs from argv or stdin at '+i)
    if(s._binding?.process){
      const target=s._binding.target.slice(1).reduce((v,key)=>v?.[key],s.topo)
      need(text(target)&&target&&s.calls[i].target===target,'inconsistent process target')
    }
  }
  for(const item of w.constructors||[]){
    need(Object.hasOwn(s.files,item.file)&&Array.isArray(item.events)&&
      (item.kind==='owner'||item.kind==='argument'&&!item.events.length),'unverified project constructor')
  }
  validatePreparation(s)
  if(s._binding?.lifecycle)validateLifecycle(s)
}

// Returned resources have one acquisition and one recovery registration. A
// repeated method name must have distinct invocations, including on failures.
function stagesOf(sample){
  const {stages,events}=sample.wire
  need(Array.isArray(stages)&&stages.length,'missing native invocation evidence')
  for(const [i,stage] of stages.entries()){
    need(Object.hasOwn(sample.files,stage.file)&&
      same(sample.wire.invocations[i],[stage.phase,stage.name,stage.line]),'unverified source invocation')
  }
  for(const event of events){
    const stage=stages[event.invocationIndex]
    const release=stage?.role==='enter'&&stage.status==='raised'&&event.phase==='cleanup'&&
      sample._binding.lifecycle.receiver==='context'&&sample._binding.cleanupFrames?.length===1
    need(stage&&(event.phase===stage.phase||release)&&event.invocation?.split('.').at(-1)===stage.name,
      'command outside its lifecycle method')
  }
  return stages.map((stage,i)=>({...stage,calls:events.filter(e=>e.invocationIndex===i)}))
}

export function validateLifecycle(sample){
  const binding=sample._binding.lifecycle
  const receiver=binding.receiver??'owner'
  const context=receiver==='context'
  const sourceRelease=binding.release==='source'
  const stages=stagesOf(sample)
  const first=stages[0]
  need(sample.wire.receiver===receiver&&first.role==='acquire','missing native acquisition')
  if(first.status==='raised'){
    need(stages.length===1&&sample.outcome!=='ok','invalid continuation after failed acquisition')
    return
  }
  if(context){
    const enter=stages[1]
    need(enter?.name==='__enter__'&&enter.role==='enter','native context entry not observed')
    if(enter.status==='raised'){
      // A factory can query state before __enter__ attempts the acquisition.
      // The read-only prefix needs an independent, successful effect witness
      // at certification time. Do not exempt a completed write before entry.
      const work=enter.calls.filter(e=>e.phase==='worker')
      const last=work.at(-1),previous=work.at(-2)
      const afterFailure=previous?.checked&&previous.exit_code!==0
      if(work.length!==enter.calls.length)need(afterFailure&&enter.calls.length===work.length+1&&
        enter.calls.at(-1).phase==='cleanup','unexpected cleanup on failed context entry')
      need((!first.calls.length||last?.checked&&last.exit_code!==0||afterFailure)&&
        stages.length===2&&sample.outcome!=='ok',
        'unpaired acquisition before context entry failed')
      return
    }
  }
  const tail=stages.filter(s=>s.phase==='cleanup')
  const cleanup=context?['__exit__']:binding.cleanup.map(x=>x.method).reverse()
  need(same(tail.map(s=>s.name),cleanup)&&tail.every(s=>s.role===(context?'exit':'cleanup')),
    'missing native cleanup or incorrect release order')
  const use=stages.slice(context?2:1,-tail.length)
  need(use.every((s,i)=>{
    const item=binding.use[i]
    if (item?.property) return s.role==='property'&&s.name===item.property.split('.')[0]&&
      (s.status==='raised'||s.property===item.property)
    return s.role==='use'&&s.name===item?.method
  })&&
    (use.length===binding.use.length||use.at(-1)?.status==='raised'),'unexpected use sequence')
  if(receiver!=='owner'){
    need(tail.length===1&&(sourceRelease||tail[0].calls.length===1),'returned object needs exactly one external cleanup')
    if(context)need(sample.wire.exitException===(use.at(-1)?.exception??null),'context exception did not reach __exit__')
  }
  if(sample.outcome==='ok'){
    need(stages.every(s=>s.status==='returned')&&use.every(s=>s.calls.length||s.role==='property')&&tail.every(s=>s.calls.length||sourceRelease)&&
      (first.calls.length||context&&stages[1].calls.length),'incomplete native lifecycle')
  }
}

export function verifyReturnedEffects(sample,steps){
  const events=sample.wire.events.filter(e=>e.phase==='worker')
  if (sample._binding?.lifecycle?.release==='source'||steps.some(s=>s.phase==='cleanup')) {
    const all=sample.wire.events
    need(all.length===steps.length&&all.every((e,i)=>(steps[i].phase||'worker')===e.phase),
      'source lifecycle order mismatch')
    const business=steps.filter(s=>s.phase!=='cleanup')
    need(business.some(s=>s.effect==='change')&&steps.every(s=>s.effect==='query'||
      s.effect==='change'&&s.offline===true&&!s.undo&&!s.state),'only isolated replay may own conditional cleanup')
    return {id:sample.id,sites:events.map(e=>operationSite(sample,e)),effects:business.map(s=>s.effect)}
  }
  need(events.length===steps.length,'incomplete returned-object effect evidence')
  let changes=0
  for(const [i,e] of events.entries()){
    const step=steps[i],stage=sample.wire.stages[e.invocationIndex]
    if(step.effect==='query'&&!step.undo)continue
    need(['acquire','enter'].includes(stage.role)&&step.effect==='change'&&step.undo&&(step.state||step.offline===true)&&!step.ownedBy,
      'returned resource permits only paired acquisition and read-only use')
    changes++
  }
  need(changes===1,'expected exactly one paired acquisition change')
  return {id:sample.id,sites:events.map(e=>operationSite(sample,e)),effects:steps.map(s=>s.effect)}
}

function operationSite(sample,event){
  return {role:sample.wire.stages[event.invocationIndex].role,sites:event.sites,
    tool:event.portableArgv[0],argc:event.portableArgv.length,checked:event.checked,stdio:event.stdio}
}

export function verifyEntryFailures(samples,witnesses,plan){
  const queries=[]
  for(const sample of samples){
    const w=sample.wire
    if(w?.receiver!=='context'||w.stages[1]?.status!=='raised')continue
    let prefix=w.events.filter(e=>e.phase==='worker')
    const previous=prefix.at(-2)
    if(previous?.invocationIndex===1&&previous.checked&&previous.exit_code!==0){
      // Only a separately paired and reviewed failure observation may follow
      // the failed acquisition. Quality also checks the exact probe + target.
      need(plan?.steps?.some(x=>x.failureOf&&x.effect==='query'&&!x.undo),'unverified failure query on context entry')
      queries.push(sample.id)
      prefix=prefix.slice(0,-1)
    }else if(!prefix.some(e=>e.invocationIndex===0))continue
    const sites=prefix.map(e=>operationSite(sample,e))
    const matches=witnesses.filter(row=>same(row.sites.slice(0,sites.length),sites))
    need(matches.length&&matches.every(row=>row.effects.slice(0,sites.length-1).every(effect=>effect==='query')&&
      row.effects[sites.length-1]==='change'),'unproven or mutating prefix before failed context entry')
  }
  return queries
}
