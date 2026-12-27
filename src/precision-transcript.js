// Inert process records. The only consumers are differential validation and
// the built-in question/reply simulator. No host, gateway or terminal adapter.
import path from 'node:path'
import {processTokens} from './precision-argv.js'

const has=(row,key)=>Object.hasOwn(row,key)
const plain=v=>v&&typeof v==='object'&&!Array.isArray(v)
const ensure=(ok,msg)=>{if(!ok)throw Object.assign(Error(msg),{outcome:'policy'})}
const stream=v=>['inherit','pipe','null'].includes(v)
const readers=new WeakSet()

export const transcriptGuide=[
  'DATA-ONLY PROCESS RECORDS. For a real process attempt whose fixed program or working directory is unsupported for a device, you may submit channel:"transcript" on the FLOW (top level beside action, entry, boundary and flow). This preserves pure data, including the exact argument boundaries. No live calls, no gateway or loopback, no host recovery.',
  'Use process:true, probe first. EVERY action needs argv and record copied from process[].record in the original probe. record:{cwd:".",stdin:"inherit",stdout:"pipe",stderr:"inherit"} is only an example. The directory must be the same fixed project-relative directory on every input for this action. Keep actual stdin text (including empty) on the action only for stdin pipe. Use a separate action for each distinct stream mapping. Query or offline:true change only, with the actual cleanup steps in the flow. No undo, task, state, observer or file observation.',
  'Only in this data-only mode, a fixed argv token can include literal Unicode, spaces and URI punctuation such as ? and [ ] around bounded {request.id} or {topo.field} scalar placeholders. Preserve each complete original token as ONE argv element. Never add manual quotes or move a fixed fragment into Python.',
  'Only in channel:"transcript", for a direct positional LIST with variable length, one token "{request.items}" plus params:{"request.items":{"type":"spread","min":0,"max":32}} expands to separate positional labels, not a comma string. Use a single complete argument placeholder. Each label may contain Unicode and spaces but must not be an option. Prove two lengths including multiple distinct elements and preserve order. Name and bounds are examples.',
  'Only for inert transcripts, a returned token used after a successful offline change may specify params:{"handle":{"type":"resource","from":"acquire"}} or type id, label or uint. The flow MUST parse the actual reply and call act("next",handle=value). Host checks the latest same-target successful output, including the named JSON field when declared. No ownership, no live task or undo is implied. Preserve native failure and cleanup paths.',
  'No interpreter, shell, metadata reader, launcher, dynamic switch, absolute program path, external directory or injected environment. Do not replace a supported guarded/host flow simply for convenience. Never change the program, attributes or flags to satisfy constraints.',
].join('\n')

function relative(name){
  return typeof name==='string'&&name.length<=320&&(name==='.'||
    name.split('/').length<=16&&name.split('/').every(s=>/^[\p{L}\p{N}_.][\p{L}\p{N}_. -]{0,79}$/u.test(s)&&
      s!=='.'&&s!=='..'&&s.trim()===s))
}

// Evidence must resolve at the original working tree, not on the member's PC.
// Use a normalized project-relative value only for an existing directory.
export function originalRecord(wire,event){
  if(!wire?.root||!event?.cwd||!event.cwdResolved||
      path.resolve(wire.root,event.cwd)!==event.cwdResolved||
      (event.cwdResolved!==wire.root&&event.cwdDirectory!==true))return
  const cwd=path.relative(wire.root,event.cwdResolved).split(path.sep).join('/')||'.'
  if(!relative(cwd))return
  const {stdin,stdout,stderr}=event.stdio||{}
  return {cwd,stdin,stdout,stderr}
}

export function originalFrame(wire,event){
  const record=originalRecord(wire,event)
  ensure(record&&event.shell===false&&event.completed,'Missing complete process metadata')
  return {argv:processTokens(event),input:event.stdin,record}
}

export function inspectTranscript(plan){
  const active=has(plan,'channel')
  ensure(active||!plan.steps.some(s=>has(s,'record')),'A process record needs its data-only channel')
  if(has(plan,'workspace')){
    ensure(active,'Initialization evidence needs the transcript channel')
    validWorkspace(plan.workspace)
  }
  if(!active)return false
  ensure(plan.channel==='transcript'&&plan.format==='pangea.precise/4','Wrong process record format')
  for(const s of plan.steps){
    const rec=s.record
    ensure(plain(rec)&&Object.keys(rec).length===4&&['cwd','stdin','stdout','stderr'].every(k=>has(rec,k))&&
      relative(rec.cwd)&&stream(rec.stdin)&&stream(rec.stdout)&&(stream(rec.stderr)||rec.stderr==='stdout')&&
      (rec.stdin==='pipe')===has(s,'stdin'),'Invalid fixed process directory, stream mapping or input')
    ensure(Array.isArray(s.argv)&&(s.effect==='query'||s.effect==='change'&&s.offline===true)&&
      !['task','undo','state','claim','resource','baseline','observe','observer','failureOf','ownedBy'].some(k=>has(s,k)),
    'Process data needs only argv queries or offline changes and native cleanup')
  }
  return true
}

// A caller cannot turn any adapter into a transcript reader by claiming it is
// simulated. These constructors are private to the package, never public API.
export const isTranscriptReader=tx=>readers.has(tx)
export function localReader({onFrame,onAction,onBinding}){
  const tx=Object.freeze({simulated:true,record:onAction,frame:onFrame,binding:onBinding,cleanup:async()=>{}})
  readers.add(tx)
  return tx
}
export function differentialReader(plan,tx,frames=[]){
  if(plan.channel!=='transcript')return tx
  return localReader({onAction:tx.record,onBinding:tx.binding,onFrame:({target,command,process},options)=>{
    frames.push(process)
    return tx.send({target,command},options)
  }})
}

// Use only bindings actually used by a step, after the host validated the
// inputs and matched any receipt. No actual values enter the public report.
export function trackedFields(steps){
  const fields=[]
  for(const step of steps)for(const [key,t] of Object.entries(step.params??{})){
    if(t.type==='spread')fields.push({step:step.name,key,kind:'spread',minimum:t.min??1})
    else if(t.from&&steps.some(s=>s.name===t.from&&s.effect==='change'))fields.push({step:step.name,key,kind:'receipt'})
  }
  return fields
}
export function checkVariation(fields,successful){
  return fields.map(({step,key,kind,minimum})=>{
    const cases=successful.map(trace=>trace.filter(x=>x.step===step).map(x=>x.bindings.get(key)))
      .filter(row=>row.length)
    ensure(cases.length>=2,'Need two complete successful originals exercising '+step+' / '+key)
    const values=cases.flat()
    if(kind==='spread'){
      const counts=new Set(values.map(value=>value.length))
      ensure(counts.size>1&&values.some(value=>new Set(value).size>=2)&&
        (minimum>0||counts.has(0)),
      'Prove different list lengths and a non-repeating positional pair, including empty when min=0: '+key)
      return {step,key,kind,samples:cases.length,counts:[...counts].sort((a,b)=>a-b)}
    }
    ensure(new Set(cases.map(row=>row[0])).size>1,
      'Vary the actual successful upstream receipt and demonstrate different returned IDs for '+step+' / '+key)
    return {step,key,kind,samples:cases.length}
  })
}

function validWorkspace(rows,withSite=false){
  const names=new Set()
  let latest=0
  ensure(Array.isArray(rows)&&rows.length>0&&rows.length<=16,'Expected observed empty initialization paths')
  for(const row of rows){
    ensure(plain(row)&&Object.keys(row).length===(withSite?4:3)&&relative(row.path)&&row.path!=='.'&&
      ['file','directory'].includes(row.kind)&&Number.isSafeInteger(row.after)&&row.after>=latest&&row.after<=64&&
      !names.has(row.path),'Invalid, out-of-order or duplicate initialization path')
    latest=row.after
    names.add(row.path)
  }
}
export function setupRecord(sample){
  const records=sample.wire?.workspace
  if(sample._binding?.workspace===undefined&&records===undefined)return undefined
  ensure(sample._binding?.workspace==='private'&&sample._binding?.process===true&&records,
    'Unverified private workspace')
  validWorkspace(records,true)
  return records.map(({path,kind,after,site})=>{
    ensure(Array.isArray(site)&&site.length===2&&typeof site[0]==='string'&&Object.hasOwn(sample.files,site[0])&&
      Number.isSafeInteger(site[1])&&site[1]>0&&after<=sample.wire.events.length&&
      sample.wire.events.slice(0,after).every(e=>!e.invocation),'Unproven original initialization site')
    return {path,kind,after}
  })
}
