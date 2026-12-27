// A snapshot is a complete reply, never an inferred truth value from a
// process status. No code from the learning project runs in this observer.
import { createHash } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'
import { inspectParser, parseObservation, parseTemplates } from './precision-observer-parser.js'
import { checkBoundRead } from './precision-observer.js'
import { liveInput, preReads, referenceInput } from './precision-observer-sequence.js'
import { PY_ABI } from './precision-worker.js'

const sha = value => createHash('sha256').update(value).digest('hex')
const fingerprint = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s)
const text = (s,n=2048) => typeof s==='string' && s.length>0 && s.length<=n && !/[\p{Cc}]/u.test(s)
const record = (s,keys) => s && typeof s==='object' && !Array.isArray(s) &&
  Object.keys(s).every(k=>keys.includes(k))
const list = (arr,n=12) => Array.isArray(arr) && arr.length<=n && new Set(arr).size===arr.length
function requireThat(ok,msg){
  if(!ok)throw Object.assign(new Error(msg),{outcome:'policy'})
}
function complete(r){
  return r && Number.isInteger(r.exit_code) && r.exit_code>=0 && r.exit_code<=255 &&
    (r.success===undefined||r.success===(r.exit_code===0)) &&
    !r.timed_out && !r.blocked && !r.error && !r.aborted && !r.stdout_truncated && !r.stderr_truncated &&
    typeof r.stdout==='string' && r.stdout.length<=65536 && !r.stdout.includes('\0') &&
    (r.stderr===undefined||typeof r.stderr==='string'&&r.stderr.length<=65536)
}
export function snapshotHash(observation){
  requireThat(complete(observation),'Incomplete resource observation')
  return sha(JSON.stringify([observation.exit_code,observation.stdout.trim(),(observation.stderr||'').trim()]))
}
// Only compare lossless objects. Reject duplicate keys and unsafe numbers.
// A reply with any additional data is a different state, not a partial match.
function structured(raw){
  const value=JSON.parse(raw)
  requireThat(value&&typeof value==='object','Expected structured observation')
  const stack=[value]
  let keys=0
  while(stack.length){
    const item=stack.pop()
    if(typeof item==='number')requireThat(Number.isSafeInteger(item),'Unsafe observation numeric precision')
    if(item&&typeof item==='object'){
      if(!Array.isArray(item))keys+=Object.keys(item).length
      for(const v of Object.values(item))stack.push(v)
    }
  }
  const lex=raw.replace(/"(?:\\.|[^"\\])*"/g,'""')
  requireThat((lex.match(/:/g)||[]).length===keys&&!/[.eE]/.test(lex.replace(/\b(?:true|false|null)\b/g,'')),
    'Ambiguous observation')
  return value
}
const own=(v,k)=>Object.hasOwn(v,k)
const index=k=>/^(?:0|[1-9]\d{0,4})$/.test(k)
// JSON Pointer additionally supports flat native keys that contain dots.
const fieldParts=p=>p.startsWith('/')?p.slice(1).split('/').map(k=>k.replaceAll('~1','/').replaceAll('~0','~')):p.split('.')
const fieldPath=x=>text(x,192)&&fieldParts(x).length<=12&&fieldParts(x).every(k=>
  index(k)||(x.startsWith('/')?/^[A-Za-z_][A-Za-z_0-9.\/~\[\]-]*$/:/^[A-Za-z_][A-Za-z_0-9-]*$/).test(k)&&
    !['constructor','prototype','__proto__'].includes(k))&&(!x.startsWith('/')||!/~(?![01])/.test(x))
const scalar=v=>text(v,512)||Number.isSafeInteger(v)
function checkSelection(s) {
  if(!own(s,'identity')&&!own(s,'volatile')&&!own(s,'instance'))return
  requireThat(s.mode==='json'&&list(s.identity)&&s.identity.length&&
    (!own(s,'volatile')||list(s.volatile))&&(!own(s,'instance')||fieldPath(s.instance)),
    'JSON observation needs nonempty identity paths')
  const all=[...s.identity,...(s.volatile||[]),...(s.instance?[s.instance]:[])]
  requireThat(all.every(fieldPath)&&new Set(all).size===all.length&&
    !all.some((k,i)=>all.some((x,j)=>i!==j&&fieldParts(k).every((part,n)=>fieldParts(x)[n]===part))),'Duplicate, overlapping or invalid observation paths')
}
function parentField(object,key){
  const parts=fieldParts(key)
  const last=parts.pop()
  let parent=object
  const container=k=>parent&&typeof parent==='object'&&Array.isArray(parent)===index(k)
  for(const k of parts) {
    requireThat(container(k)&&own(parent,k),'Incomplete observation')
    parent=parent[k]
  }
  requireThat(container(last),'Missing observation parent')
  return [parent,last]
}
// Preserve every key, nesting, scalar type and array order. An observation
// can discard only the VALUE of a declared noise field, never its presence.
function project(s,raw){
  const value=structured(raw)
  const ids=s.identity.map(path=>{
    const [parent,k]=parentField(value,path)
    requireThat(own(parent,k)&&scalar(parent[k]),'Missing or malformed resource identity')
    return parent[k]
  })
  let instance
  if(s.instance){
    const [parent,k]=parentField(value,s.instance)
    if(own(parent,k)&&parent[k]!==null){
      requireThat(scalar(parent[k]),'Malformed resource instance')
      instance=parent[k]
    }
  }
  for(const path of s.volatile||[]){
    const [parent,k]=parentField(value,path)
    requireThat(own(parent,k)&&scalar(parent[k]),'Missing or malformed volatile field')
    parent[k]=typeof parent[k]
  }
  return {value,ids,instance}
}
function stableHash(obj,depth=0){
  requireThat(depth<32,'Observation nesting too deep')
  if(Array.isArray(obj))return sha('A'+JSON.stringify(obj.map(x=>stableHash(x,depth+1))))
  if(obj&&typeof obj==='object')return sha('M'+JSON.stringify(Object.keys(obj).sort().map(k=>[k,stableHash(obj[k],depth+1)])))
  return sha('V'+JSON.stringify(obj))
}
function baselineKey(s,before,after){
  const a=project(s,before)
  const b=project(s,after)
  requireThat(isDeepStrictEqual(a.ids,b.ids)&&(!s.instance||b.instance!==undefined&&b.instance!==a.instance),
    'Expected unchanged identity and a distinct bound instance')
  requireThat(!isDeepStrictEqual(a.value,b.value),'No distinct stable postcondition')
  return stableHash(a.value)
}
function expected(w){
  requireThat(typeof w.expectBefore==='string'&&w.expectBefore.length<=8192&&
    w.before===snapshotHash({exit_code:0,stdout:w.expectBefore}),'Supplemental baseline must be a complete successful observation')
}
function checkParser(state,extra){
  if(!own(state,'parser'))return
  requireThat(extra&&state.mode==='json'&&state.identity?.length,
    'An observer parser requires a supplemental query and JSON identity')
  inspectParser(state.parser)
}
const expectedAfter=g=>g.parser?g.parsed.after:g.after
export function expectedInstance(g){
  return g.instance?project(g,expectedAfter(g)).instance:undefined
}
export function validateGuard(g){
  requireThat(record(g,['version','resource','probe','before','after','mode','settleMs','dependsOn','watch','digest',
    'extra','expectBefore','argv','identity','instance','volatile','stable','parser','parsed']) &&
    g.version===1 && fingerprint(g.digest)&&text(g.resource,2048)&&text(g.probe)&&fingerprint(g.before)&&
    ['trim','json'].includes(g.mode)&&typeof g.after==='string'&&g.after.length<=8192&&!g.after.includes('\0')&&
    Number.isSafeInteger(g.settleMs)&&g.settleMs>=0&&g.settleMs<=3000&&
    list(g.dependsOn,24)&&g.dependsOn.every(k=>text(k,2048)&&k!==g.resource)&&
    list(g.watch)&&g.watch.every(w=>record(w,['command','before','expectBefore','prepare','expectAfter','argv'])&&text(w.command)&&fingerprint(w.before)&&w.command!==g.probe)&&
    new Set(g.watch.map(w=>w.command)).size===g.watch.length,'Invalid resource observation contract')
  if(own(g,'argv')){
    requireThat(g.extra,'Unbound observation arguments')
    checkBoundRead(g.probe,g.argv)
  }
  requireThat(preReads(g).length<=6,'Too many precursor reads')
  for(const w of g.watch){
    if(own(w,'argv')){
      requireThat(g.extra&&own(w,'expectBefore'),'Unbound protected arguments')
      checkBoundRead(w.command,w.argv)
    }
    if(own(w,'prepare'))requireThat(g.extra&&w.prepare===true&&own(w,'expectBefore'),'Unbound precursor')
    if(own(w,'expectAfter'))requireThat(w.prepare===true&&typeof w.expectAfter==='string'&&
      w.expectAfter.length<=8192&&!w.expectAfter.includes('\0'),'Invalid precursor applied state')
  }
  checkSelection(g)
  checkParser(g,g.extra)
  if(g.parser){
    requireThat(record(g.parsed,['abi','before','after'])&&g.parsed.abi===PY_ABI&&
      [g.parsed.before,g.parsed.after].every(raw=>typeof raw==='string'&&raw.length<=32768),
      'Invalid parsed reference values or Python ABI')
  }else requireThat(!own(g,'parsed'),'Unexpected parsed reference values')
  const before=g.parser?g.parsed.before:g.expectBefore,after=expectedAfter(g)
  if(g.mode==='json')structured(after)
  if(own(g,'extra')){
    requireThat(g.extra===true,'Invalid supplemental observer')
    expected(g)
  }else requireThat(!own(g,'expectBefore'),'Unexpected supplemental baseline')
  for(const w of g.watch)if(own(w,'expectBefore')){
    requireThat(g.extra,'Unexpected supplemental watch')
    expected(w)
  }
  if(g.identity){
    const applied=project(g,after)
    requireThat(fingerprint(g.stable)&&g.stable!==stableHash(applied.value)&&(!g.instance||applied.instance!==undefined),
      'Invalid stable observation')
    if(g.extra)requireThat(g.stable===baselineKey(g,before,after),'Mismatched stable baseline')
    if(g.instance){
      // Two field names for the same configuration ID do not distinguish
      // a fresh allocation from an object already owned by another user.
      requireThat(!applied.ids.some(id=>String(id)===String(applied.instance)),
        'Instance must differ from the stable resource identity')
    }
    if(g.parser){
      // This is the host's concrete actionLedger resource, including every
      // placeholder common to the write and recovery. No worker assertion.
      const resource=JSON.parse(g.resource)
      requireThat(Array.isArray(resource)&&Array.isArray(resource[2])&&resource[2].length&&
        resource[2].every(v=>applied.ids.some(id=>String(id)===v)),
        'Parsed identity does not cover the bound resource')
    }
  }else requireThat(!own(g,'stable'),'Unexpected projection')
  requireThat(snapshotHash({exit_code:0,stdout:g.after})!==g.before,'No distinct postcondition')
  if(g.extra&&g.mode==='json')requireThat(!isDeepStrictEqual(structured(before),structured(after)),
    'No distinct JSON postcondition')
  return g
}
// Only parser-backed observations are asynchronous. Preserve the synchronous
// API for existing text and structured contracts.
export function classifyGuard(g,observation,watchResults=[],audit){
  try{
    validateGuard(g)
    if(!Array.isArray(watchResults)||watchResults.length!==g.watch.length)return 'unknown'
    // Never lose a witnessed conflict because another observation timed out.
    if(changedProtection(g,watchResults))return 'foreign'
    if(!complete(observation))return 'unknown'
    const watched=g.watch.every((w,i)=>complete(watchResults[i])&&watchResults[i].exit_code===0)
    const accept=value=>{
      // An unchanged prefix must keep its original value. When the source
      // reads several changing records, all must reflect the same phase.
      const contradiction=g.watch.some((w,i)=>w.prepare&&complete(watchResults[i])&&watchResults[i].exit_code===0&&
        watchResults[i].stdout!==(value==='owned'?w.expectAfter??w.expectBefore:w.expectBefore))
      return contradiction?'foreign':watched?value:'unknown'
    }
    if(!g.identity&&snapshotHash(observation)===g.before)return accept('before')
    if(observation.exit_code!==0||observation.stderr?.trim())return 'unknown'
    if(g.identity){
      const compare=raw=>{
        const live=project(g,raw)
        const expected=project(g,expectedAfter(g))
        if(!isDeepStrictEqual(live.ids,expected.ids))return 'foreign'
        if(stableHash(live.value)===g.stable)return accept('before')
        return isDeepStrictEqual(live.value,expected.value)?accept('owned'):'foreign'
      }
      if(g.parser)return parseObservation(g.parser,liveInput(g,observation.stdout,watchResults)).then(value=>{
        if(audit)audit.parsedSha256=stableHash(value)
        return compare(JSON.stringify(value))
      }).catch(()=>'unknown')
      return compare(observation.stdout)
    }
    const match=g.mode==='json'?isDeepStrictEqual(structured(observation.stdout),structured(g.after)):
      observation.stdout.trim()===g.after.trim()
    // This result is sufficient ONLY under a trusted host's exclusive
    // assignment. A matching observation alone cannot grant an assignment.
    return match?accept('owned'):'foreign'
  }catch{return 'unknown'}
}

export function changedProtection(g,watchResults){
  return g.watch.some((w,i)=>{
    const row=watchResults[i]
    if(!complete(row)||row.exit_code!==0)return false
    if(w.prepare)return Boolean(row.stderr?.trim())||(row.stdout!==w.expectBefore&&row.stdout!==w.expectAfter)
    return snapshotHash(row)!==w.before
  })
}
// Includes the query scope: two instruments on the same device can both
// identify an object as "1". No dynamic values are accepted from the worker.
export function resourceKey(g){
  if(!g.identity)return undefined
  const pairs=project(g,expectedAfter(g)).ids.map((v,i)=>[JSON.stringify(fieldParts(g.identity[i])),v])
  return sha(JSON.stringify([g.probe,pairs.sort(([a],[b])=>a.localeCompare(b))]))
}

export function inspectState(s,rule,steps,slots){
  const state=s.state
  const query=k=>steps.find(a=>a.name===k&&a.target===s.target&&a.effect==='query')
  const extra=own(s,'observer')
  requireThat(s.effect==='change'&&s.undo&&(extra?
    s.observer&&!own(s,'baseline')&&!own(s,'claim'):query(s.baseline))&&
    record(state,['after','mode','settleMs','watch','dependsOn','identity','instance','volatile','parser'])&&
    typeof state.after==='string'&&state.after.length<=8192&&!state.after.includes('\0')&&
    (state.mode===undefined||['json','trim'].includes(state.mode))&&
    (state.settleMs===undefined||Number.isInteger(state.settleMs)&&state.settleMs>=0&&state.settleMs<=3000)&&
    slots(state.after).every(k=>rule.args.includes(k)),'Expected a complete bound state.after and a same-target baseline')
  checkSelection(state)
  checkParser(state,extra)
  const watch=state.watch===undefined?[]:state.watch
  const deps=state.dependsOn===undefined?[]:state.dependsOn
  requireThat(list(watch)&&watch.every(k=>query(k)&&k!==s.baseline&&slots(query(k).command).every(t=>rule.args.includes(t))),
    'Expected unique protected observations on this target')
  requireThat(list(deps)&&deps.every(k=>steps.some(a=>a!==s&&a.name===k&&a.state&&a.target===s.target)),
    'Resource dependencies must be registered guarded changes on the same target')
  // Direction is independent of where declarations are listed.
  const done=new Set(),active=new Set()
  function visit(a){
    if(done.has(a))return
    requireThat(!active.has(a)&&Array.isArray(a.state.dependsOn??[]),'Invalid or cyclic resource dependencies')
    active.add(a)
    for(const k of a.state.dependsOn||[]){
      const next=steps.find(t=>t.name===k&&t.state)
      requireThat(next,'Unknown resource dependency')
      visit(next)
    }
    active.delete(a)
    done.add(a)
  }
  visit(s)
}

export function bindGuard({s,sample,resource,target,values,observed,registered,render,digest}){
  const matches=r=>r.target===target&&[...r.values].every(([k,v])=>values.get(k)===v)
  const replies=[]
  const watch=(s.state.watch||[]).map(name=>{
    const r=observed.findLast(row=>row.name===name&&matches(row))
    requireThat(r&&r.code===0&&!r.reply.stderr?.trim(),'Missing successful protected observation '+name)
    replies.push(r.reply)
    return {command:r.command,before:snapshotHash(r.reply)}
  })
  const extra={}
  if(s.observer){
    requireThat(sample.reply.exit_code===0&&!sample.reply.stderr?.trim(),'Supplemental observation requires a successful sample')
    extra.extra=true
    extra.expectBefore=sample.reply.stdout
    if(sample.argv)extra.argv=sample.argv
    for(const w of sample.watch||[]){
      requireThat(w.reply.exit_code===0&&!w.reply.stderr?.trim(),'Protected observation requires a successful sample')
      watch.push({command:w.command,before:snapshotHash(w.reply),expectBefore:w.reply.stdout,
        ...(w.argv?{argv:w.argv}:{}),...(w.prepare?{prepare:true}:{}),
        ...(own(w,'expectAfter')?{expectAfter:w.expectAfter}:{})})
      replies.push(w.reply)
    }
  }
  const dependsOn=(s.state.dependsOn||[]).flatMap(name=>{
    const parents=registered.filter(r=>r.name===name&&r.target===target)
    requireThat(parents.length,'Missing live parent '+name)
    // All instances are included conservatively, including fan-in.
    return parents.map(p=>p.resource)
  })
  const after=render(s.state.after)
  checkSelection(s.state)
  checkParser(s.state,extra.extra)
  if(s.state.identity){
    requireThat(sample.reply.exit_code===0&&!sample.reply.stderr?.trim(),'Identity requires successful baseline')
    extra.identity=s.state.identity
    for(const key of ['volatile','instance'])if(own(s.state,key))extra[key]=s.state[key]
  }
  const bound={version:1,resource,probe:sample.command,before:snapshotHash(sample.reply),
    after,mode:s.state.mode??'trim',settleMs:s.state.settleMs??0,watch,dependsOn,digest,...extra}
  if(s.state.parser){
    const parser=s.state.parser
    return parseTemplates(parser,referenceInput(bound,false),referenceInput(bound,true)).then(parsed=>validateGuard({...bound,parser,parsed,
      stable:baselineKey(s.state,parsed.before,parsed.after)}))
  }
  if(s.state.identity)bound.stable=baselineKey(s.state,sample.reply.stdout,after)
  const guard=validateGuard(bound)
  requireThat(classifyGuard(guard,sample.reply,replies)==='before',
    'Inconsistent baseline')
  if(guard.mode==='json'&&sample.reply.exit_code===0){
    requireThat(!isDeepStrictEqual(structured(sample.reply.stdout),structured(guard.after)),'No distinct postcondition')
  }
  return guard
}

