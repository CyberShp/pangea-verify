import {isDeepStrictEqual as same} from 'node:util'
import {randomBytes} from 'node:crypto'
import {argvCommand,shellJoin} from './precision-argv.js'
import {processArgv} from './precision-evidence.js'
import {preReads,nativeReplies,parserInput} from './precision-observer-sequence.js'
import {observerEvidence} from './precision-observer.js'
import {parseObservation} from './precision-observer-parser.js'
import {observedSteps} from './precision-quality.js'

const parserGuide=[
  'For a supplemental observer with structured, dynamic, or multiline text, state.parser may be a Python source STRING defining compute(stdout). It runs independently in a fresh compute sandbox even during recovery. Its input is the complete read stdout string, or an ordered list of complete stdout strings for one multi-read entry (prepare then primary, excluding watch). It must return the SAME dictionary, list or tuple as the original query entry, including identity, ownership, other users, arrays and status. No action, request, topo, clocks, files or transport. Match the source on malformed input too. Never invent missing values or infer a Boolean ownership decision. Use observe to check the original result first.',
  'Return the complete list or tuple directly; it is automatically wrapped as {"value":[...]}. Use identity:["value.0.key"] for the key of a first record, or ["value.0"] if the first element itself is the resource ID. Array indices are zero-based dot components. A flat key containing dots can use a JSON Pointer path, e.g. /field.name for the exact key field.name. Retain every record in order, including neighbors. A Boolean or bare status string cannot establish ownership.',
  'Keep observer.before and state.after as complete RAW stdout templates with real line breaks and the same {request.key} or {name} variables as the action. Use mode:"json" and identity paths into the parsed dictionary. All resource identifiers shared by write and undo must occur as identity values in both states. Only reviewed scalar telemetry may be volatile. If the original entry cannot establish resource identity, use offline replay. Only a process capture may cite an executed source fragment that defines part of the read argv; the final captured command must still match exactly.',
  'Syntax for a source that returns {"key":..., "mode":...} from two lines: observer.before="key={request.key}\\nmode=idle", state={"after":"key={request.key}\\nmode=held","mode":"json","identity":["key"],"parser":"def compute(stdout):\\n    a,b=stdout.splitlines()\\n    if not a.startswith(\'key=\') or not b.startswith(\'mode=\'): raise ValueError()\\n    return {\'key\':a[4:],\'mode\':b[5:]}"} . Adapt to the actual source; use its own exact parser semantics and read entry.'
].join('\n')

export const discoveryGuide=[
  'Discover resource identity, observation gaps, side effects, ownership, preexisting users and cleanup. Search beyond the selected scenario across the WHOLE source tree: other callers, queries, polling, assertions, tests, teardown. Use grep and read the actual independent query definition. No tool manuals or guessed probes.',
  'The workflow reproduces only original business calls. If no adequate earlier read exists, an independently sourced resource observation can instead run exclusively in the host, outside flow, before write, after write, before undo and after undo. Never add these calls to original samples. Prefer an actual earlier query when sufficient. For plain query tasks none of this is required.',
  'For a change with no original baseline: omit claim and baseline. Supply observer:{command:"<template for original query>",before:"<exact safe available stdout>",entry:"module.query",boundary:{...},file:"relative source path",excerpt:"short verbatim source containing fixed query words",reason:"how query, availability, post-state, dependencies and exclusive restoration follow from the source"}. Include state:{after:"<exact successful observed stdout>"} as usual. Both require exit 0 with no stderr; failures never establish absence. The host authorizes exclusivity, never the workflow. The action may be first and may finish. Optional observer.watch:[same observer descriptor without watch] for protected reads. Each query must consume the complete response. Protected watch entries are single reads. Only when all affected objects are covered. A mere undo or successful exit cannot justify a write.',
  'If the original observer.entry needs several read-only calls, record each preceding call IN ORIGINAL ORDER as observer.prepare:[{command,before,after?,file,excerpt,reason}] (1-6 steps). Prepare shares that one native entry, it is distinct from boundary.prepare. Use the final query as observer.command. For each precursor supply the exact successful stdout before and, only if it changes, after. The host requires all observations to agree before proceeding. Never omit setup queries, invent alternate commands or insert changes. Use argv instead of command on any observer, prepare or watch for locale prefixes or quoted labels exactly as for actions.',
  'observer.entry is a REAL separate query callable anywhere in this project. Its boundary defaults to the business boundary; if needed give its own complete boundary. Each business success request is reused to invoke this query in the original sandbox twice, once per state. Read the function, exact terminal and supporting original file. Require two varying successful requests binding distinct identifiers. The query template must include every resource placeholder common to command and undo. Use original source tests to choose valid complete expected observations. Never embed local IDs or source evidence in the guide.',
  'Explore ANY original query helper via action "observe" with entry,boundary,samples as for probe. This is original-only capture on the trusted project, with NO device access. For writes with NO original precheck use a real negative exercising the write or cleanup plus two successful requests; do not invent a precheck rejection. If a separate read is absent or cannot show ownership, identify the concrete missing evidence and use offline replay.',
  'Optional state.mode:"json" allows identity:["field","parent.key"] for stable fields, volatile:["metrics.sampleTime"] for independently justified scalar noise only, instance:"new.id" for a deterministic new instance id, distinct from stable resource identity and not a status, object name or configuration ID. volatile/instance require identity. Never exclude identity, ownership, state or user fields. For ambiguous or shared targets, incomplete probes or conditional effects without recovery prevent guarded use.',
  parserGuide,
].join('\n')

const need=(ok,message)=>{if(!ok)throw Error('Discovery: '+message)}
function portable(o) {
  const pick=q=>{
    const {command,before,argv}=q
    if(!Object.hasOwn(q,'argv'))return {command,before}
    need(!Object.hasOwn(q,'command'),'use either command or argv for an observation')
    return {command:argvCommand(argv),argv,before}
  }
  const prepare=q=>({...pick(q),...(Object.hasOwn(q,'after')?{after:q.after}:{})})
  return {...pick(o),...(o.prepare?{prepare:o.prepare.map(prepare)}:{}),...(o.watch?{watch:o.watch.map(pick)}:{})}
}
export function separateObservations(response) {
  const sources=new Map()
  for(const action of response.actions||[]){
    if(!Object.hasOwn(action,'observer'))continue
    need(action.effect==='change'&&action.observer&&typeof action.observer==='object'&&!sources.has(action.name),'invalid supplementary observer')
    sources.set(action.name,action.observer)
    action.observer=portable(action.observer)
  }
  return sources
}

function nativeCalls(guard,target){
  return [...preReads(guard).map(w=>w.command),guard.probe].map(command=>({target,command}))
}
export function validateObserverTrace(sample,binding,calls,replies){
  need(replies.length===calls.length&&replies.every(r=>typeof r==='string')&&same(sample.replies,replies)&&
    same(sample.calls,calls)&&(!sample.phases||same(sample.phases,calls.map(()=>'worker'))),
    'supplementary query must exactly match every original raw read on the same target: '+JSON.stringify(sample.calls)?.slice(0,300))
  if(!binding?.process)return
  const wire=sample.wire
  need(wire?.version===1&&wire.terminal==='subprocess.Popen'&&!wire.incomplete&&
    wire.count===calls.length&&wire.events?.length===calls.length,
    'missing or incomplete final process observation')
  for(const [i,event] of wire.events.entries()){
    need(event?.completed&&event.shell===false&&event.stdin===null&&event.phase==='worker'&&
      event.stdout===replies[i]&&event.exit_code===0&&!event.stderr&&
      shellJoin(processArgv(wire,event))===calls[i].command,
      'missing or inconsistent final process observation at '+i)
  }
}

// Re-run the portable parser on the exact same bytes consumed by the
// independent original entry, including independent-review samples.
export async function compareObserverParser(guard,sample){
  const calls=nativeCalls(guard,JSON.parse(guard.resource)[0])
  need(same(sample.calls,calls),'parser comparison requires one matching raw read per native query step')
  validateObserverTrace(sample,sample._binding,calls,sample.replies)
  let result=null,outcome='ok'
  try{result=await parseObservation(guard.parser,parserInput(sample.replies))}
  catch(err){
    if(!['parse','condition'].includes(err.outcome))throw err
    outcome=err.outcome
  }
  need(outcome===sample.outcome&&(outcome!=='ok'||same(result,sample.result)),
    'observer parser differs from original on '+sample.id+' ('+outcome+' vs '+sample.outcome+')')
  return {id:sample.id,outcome,result}
}

function parserProbes(q){
  const raw=q.vector.replies.at(-1)
  const stimuli=new Map([['empty',''],['cut',raw.slice(0,Math.floor(raw.length/2))],
    ['line-end',raw.replace(/\r?\n/g,'\r\n')+'\r\n'],
    ['extra-row',raw.trimEnd()+'\n'+raw.trimEnd().split(/\r?\n/).at(-1)]])
  // Vary a concrete changed field rather than only the framing. Keeping
  // its lexical type exposes parsers that hard-code the demonstrated value.
  const atoms=raw.split(/([\p{L}\p{N}_]+)/u)
  const prior=q.guard.expectBefore.split(/([\p{L}\p{N}_]+)/u)
  const field=atoms.findIndex((v,i)=>i%2===1&&v!==prior[i])
  if(field!==-1){
    const token=atoms[field]
    atoms[field]=/^\d+$/.test(token)?String(Number(token.slice(-8))+1):token+randomBytes(3).toString('hex')
    stimuli.set('field',atoms.join(''))
  }
  const ids=JSON.parse(q.guard.resource)[2]
  for(const [i,id] of ids.entries()){
    if(!id||!raw.includes(id))continue
    const replacement=/^\d+$/.test(id)?String(1+randomBytes(3).readUIntBE(0,3)):'Probe'+randomBytes(5).toString('hex')
    stimuli.set('identity-'+i,raw.replaceAll(id,replacement))
  }
  const seen=new Set([raw]),questions=[]
  for(const [kind,value] of stimuli){
    if(seen.has(value)||value.length>8192)continue
    seen.add(value)
    questions.push({...q,kind,vector:{...q.vector,id:q.vector.id+'-'+kind,replies:[...q.vector.replies.slice(0,-1),value]}})
  }
  return questions
}

// Capture extra reads independently of the business trace. Entry bindings and source
// evidence remain local. Never substitute a simulated baseline for the live host read.
export async function certifyObservations({sources,plan,reference,analysis,source,tools,bind,replay,audit,boundary}){
  if(!sources.size)return 0
  const evidence=[],groups=new Map()
  for(const [name,d] of sources){
    const reads=[]
    for(const desc of [d,...(d.watch||[])]){
      need(desc.entry&&desc.entry!==analysis.entry,'identify a separate query entry outside the business flow')
      const binding=desc.boundary??boundary
      for(const q of [...(desc.prepare||[]),desc]){
        await observerEvidence(source,tools,q,{process:binding?.process===true})
      }
      const origin=await bind({entry:desc.entry,boundary:binding})
      reads.push({desc,binding,origin,questions:[]})
    }
    groups.set(name,reads)
  }
  let count=0
  for(const seed of reference.samples.filter(x=>x.outcome==='ok')){
    const registrations=new Map()
    const actions=await observedSteps(plan,seed,registrations)
    for(const [i,{guard,target}] of registrations){
      const name=actions[i].name
      if(!groups.has(name))continue
      need(guard?.extra===true&&guard.watch.length>=(sources.get(name).watch?.length||0),'no host observation contract')
      const matches=[{command:guard.probe,expectBefore:guard.expectBefore},...guard.watch.filter(w=>!w.prepare&&Object.hasOwn(w,'expectBefore'))]
      for(const [k,reader] of groups.get(name).entries()){
        const observation=matches[k]
        need(++count<=64&&typeof observation?.expectBefore==='string','unbound or excessive reads')
        const states=k?[observation.expectBefore]:[observation.expectBefore,guard.after]
        for(const [phase,reply] of states.entries()){
          const calls=k?[{command:observation.command,target}]:nativeCalls(guard,target)
          const replies=k?[reply]:nativeReplies(preReads(guard),reply,phase===1)
          reader.questions.push({phase,command:observation.command,calls,guard,vector:{
            id:'observe-'+count+'-'+phase,request:seed.request,topo:seed.topo,replies,_binding:reader.binding}})
        }
      }
    }
  }
  for(const [name,readers] of groups)for(const [k,{origin,questions,desc}] of readers.entries()){
    need(questions.length>0&&(k||new Set(questions.map(x=>x.command)).size>=2),
      'need original query across two distinct resource identities on '+name)
    const parsed=!k&&questions[0].guard.parser
    if(parsed)questions.push(...parserProbes(questions[1]))
    const captured=await replay(questions.map(x=>x.vector),origin)
    need(captured.samples.length===questions.length,'incomplete read evidence')
    const comparisons=[]
    for(const [i,s] of captured.samples.entries()){
      const q=questions[i]
      need((q.kind||s.outcome==='ok')&&s.id===q.vector.id,'supplementary query failed or returned a different sample')
      validateObserverTrace(s,q.vector._binding,q.calls,q.vector.replies)
      need([desc,...(desc.prepare||[])].every(d=>s.files?.[d.file])&&
        Object.keys(origin.files).every(f=>s.files[f]===origin.files[f]),'query evidence must be in actual executed source files')
      if(!q.kind&&q.phase)need(!same(s.result,captured.samples[i-1].result),'original read cannot distinguish available and applied states')
      if(parsed){
        const result=await compareObserverParser(q.guard,s)
        comparisons.push({kind:q.kind??(q.phase?'after':'before'),...result})
      }
      for(const [file,digest] of Object.entries(s.files)){
        need(source.files.has(file)&&await source.digest(file)===digest,'changed query dependencies')
        analysis.files[file]=digest
      }
    }
    evidence.push({name,watch:k>0,entry:origin.entry,file:desc.file,excerpt:desc.excerpt,reason:desc.reason,captured,
      ...(desc.prepare?{prepare:desc.prepare.map(({file,excerpt,reason})=>({file,excerpt,reason}))}:{}),
      ...(parsed?{parserTrials:comparisons}:{})})
  }
  audit.observations=evidence
  return evidence.length
}
