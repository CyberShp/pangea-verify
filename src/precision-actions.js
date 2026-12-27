// Explicit-effect flow actions. The semantics come from a reviewed plan.
// The host binds every parameter and retains both the baseline and the
// recovery independently of the Python worker.
import { validateSkipOnExit } from './precision-ack.js'
import { bindGuard } from './precision-state.js'
import { ioRule, stdinArgs } from './precision-observe.js'
import { stripLocale, inspectArgv, inspectParams, typedValue, verifySources } from './precision-argv.js'
import { inspectObserver, observerSample } from './precision-observer.js'
import { pathParts } from './precision-path.js'

export const semanticFields=['phase','offline','failureOf','effect','raw','baseline','claim','resource','ownedBy','state','observe','stdin','argv','params','observer']

function check(ok,why){if(!ok)throw Object.assign(new Error(why),{outcome:'policy'})}
const unique=keys=>[...new Set(keys)]
const present=(item,keys)=>keys.some(k=>Object.hasOwn(item,k))
const inputKey=k=>k.includes('.')||k.includes('[')
const asList=x=>Array.isArray(x)?x:[x]
function containsValue(row,value){
  const token=value.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')
  return new RegExp('(?:^|[^a-zA-Z0-9_.+-])'+token+'(?:$|[^a-zA-Z0-9_.+-])').test(row)
}

// A command is one approved executable and a sequence of literal and bound
// argument fragments. No parsing of a command's business vocabulary.
export function commandRule(text,{slot,slots,fixedTool,badOption}){
  check(typeof text==='string' && text.length<=1600 && text.trim()===text,'Invalid command template')
  check(!text.replace(slot,'').includes('#'),'Unexpected comment in template')
  const template=text.replace(slot,'#')
  check(/^[a-zA-Z0-9#_. :,=+@%/-]+$/.test(template),'Unsupported shell or template syntax')
  const [tool,...words]=stripLocale(template.split(/ +/))
  check(fixedTool(tool),'Expected one fixed device executable')
  for(const word of words){
    const key=word.split('=',1)[0]
    check(!key.startsWith('-')||(!key.includes('#')&&!badOption(key)),'Unsafe or dynamic option name')
    check(!word.includes('=')||!key.includes('#'),'Dynamic assignment key')
    check(!/(^|[=/])\.\.(\/|$)/.test(word),'Relative traversal in argument')
  }
  return {tool,args:unique(slots(text))}
}

export function semanticValue(value,empty){
  check((typeof value==='string'||(Number.isFinite(value)&&Math.abs(value)<=Number.MAX_SAFE_INTEGER))&&
    ((empty&&value==='')||/^[a-zA-Z0-9_][a-zA-Z0-9_.,:@%+/-]{0,511}$/.test(String(value)))&&
    value!=='REDACTED'&&!String(value).split('/').includes('..'),'Invalid single action argument')
  return String(value)
}

function wireRule(s,syntax){
  const rule=Object.hasOwn(s,'argv')?inspectArgv(s,syntax):ioRule(s,syntax)??commandRule(s.command,syntax)
  return {...rule,args:unique([...rule.args,...stdinArgs(s,syntax)])}
}

function identity(s,front,back,{slot,slots}){
  const shared=front.args.filter(k=>back.args.includes(k))
  const resource=s.resource??shared.map(k=>'{'+k+'}').join('/')
  check(typeof resource==='string'&&resource.length>0&&resource.length<=1024&&
    /^[a-zA-Z0-9_.:/,=+@%-]+$/.test(resource.replace(slot,'v')),'Expected resource identifying the change')
  const keys=unique(slots(resource))
  check(keys.every(k=>shared.includes(k)),'Resource must be bound in both the change and recovery')
  check(shared.every(k=>keys.includes(k)),'Resource omitted a shared identity argument')
  if(!keys.length)check([s.command,s.undo.command].every(t=>t.split(/ +/).slice(1).includes(resource)),
    'A literal resource must appear in both commands')
  return {resource,keys}
}

function inspectClaim(s,keys,params,syntax){
  const claim=s.claim
  check(claim&&typeof claim==='object'&&!Array.isArray(claim)&&
    Object.keys(claim).every(k=>['old','absentCodes','absentText','absentRow'].includes(k)),'Invalid ownership claim')
  if(Object.hasOwn(claim,'old')){
    check(Object.keys(claim).length===1&&typeof claim.old==='string'&&
      !inputKey(claim.old)&&params.includes(claim.old),'Bind a baseline value to an undo-only argument')
  }else{
    check(present(claim,['absentCodes','absentText','absentRow']),'Missing evidence of absence')
    validateSkipOnExit(claim.absentCodes)
    if(claim.absentText!==undefined){
      check(Array.isArray(claim.absentText)&&claim.absentText.length>0&&claim.absentText.length<=16&&
        claim.absentText.every(x=>typeof x==='string'&&x.length<=512),'Invalid absent text')
    }
    if(claim.absentRow!==undefined){
      const fields=asList(claim.absentRow)
      check(claim.absentText===undefined&&fields.length&&fields.length<=16&&
        fields.every(f=>typeof f==='string'&&keys.some(k=>f==='{'+k+'}')),
      'Each absentRow field must be a single resource placeholder')
    }
  }
  const baseline=wireRule(paramsOf(s.baseline,syntax.steps),syntax)
  // A list of one tenant's records cannot prove absence in another.
  // Every dynamic scope used by the query must be bound to this resource.
  check(baseline.args.every(k=>keys.includes(k)),'Baseline scope is not bound to the changed resource')
  const scoped=keys.filter(k=>!baseline.args.includes(k))
  check(!baseline.args.length||!scoped.length||Object.hasOwn(claim,'old')||claim.absentRow!==undefined,
    'Scoped absence must identify the same resource')
  return {scoped}
}
function paramsOf(name,steps){
  const match=steps.find(t=>t.name===name)
  check(match,'Unknown referenced action')
  return match
}

export function actionRule(s,syntax){
  return inspectParams(s,inspectAction(s,syntax),syntax)
}
function inspectAction(s,syntax){
  check(['query','task','change'].includes(s.effect)&&
    (s.raw===undefined||typeof s.raw==='boolean')&&!Object.hasOwn(s,'subcommands'),'Expected explicit effects on every action')
  const operationSyntax=s.state&&s.effect==='change'&&s.argv?{...syntax,fixedTool:syntax.changeTool}:syntax
  const front=wireRule(s,operationSyntax)
  const rule={...front,indexes:[],semantic:true}
  if(Object.hasOwn(s,'offline')){
    check(s.offline===true&&s.effect==='change'&&!present(s,['baseline','claim','observer','state','ownedBy','resource','failureOf']),
      'Only unguarded migration changes can be offline')
    if(!s.undo)return rule
    check(Object.keys(s.undo).every(k=>['command','ack','skipOnExit','stdin','argv'].includes(k)),'Invalid offline cleanup')
    validateSkipOnExit(s.undo.skipOnExit)
    const back=wireRule(s.undo,operationSyntax)
    check(back.args.every(k=>front.args.includes(k)||inputKey(k)),'Use original inputs or forward parameters for cleanup')
    return {...rule,args:unique([...front.args,...back.args])}
  }
  if(s.effect!=='change'){
    check(!present(s,['undo','baseline','ownedBy','resource','claim','state','observer']),'Only a change may declare recovery or ownership')
    return rule
  }
  check(s.observer||!s.after.includes('start'),'A change needs an earlier baseline or independent observer')
  if(Object.hasOwn(s,'ownedBy')){
    const owner=paramsOf(s.ownedBy,syntax.steps)
    check(!present(s,['baseline','claim','undo','observer'])&&owner.effect==='change'&&owner.undo&&
      !Object.hasOwn(owner,'ownedBy')&&owner.claim&&!Object.hasOwn(owner.claim,'old'),
      'A child change must refer to a reversible creation')
    const origin=wireRule(owner,syntax)
    const scope=identity(owner,origin,wireRule(owner.undo,syntax),syntax)
    check(scope.keys.length>0&&scope.keys.every(k=>front.args.includes(k))&&
      front.tool===origin.tool&&s.target===owner.target&&(s.resource===undefined||s.resource===scope.resource),
      'Child change must bind the same resource, executable and device as its owner')
    return {...rule,...scope}
  }
  check(s.undo&&typeof s.undo==='object'&&Object.keys(s.undo).every(k=>['command','ack','skipOnExit','stdin','argv'].includes(k)),
    'Change needs a recovery')
  validateSkipOnExit(s.undo.skipOnExit)
  const back=wireRule(s.undo,operationSyntax)
  check(s.observer||front.tool===back.tool,'Recovery executable does not match')
  if(!s.observer)check(paramsOf(s.baseline,syntax.steps).effect==='query','Baseline must refer to an earlier query')
  const scope=identity(s,front,back,syntax)
  const extra=back.args.filter(k=>!front.args.includes(k))
  if(Object.hasOwn(s,'observer')){
    check(!extra.length,'A supplemental observer cannot supply extra undo arguments')
    inspectObserver(s,syntax,scope)
    return {...rule,...scope}
  }
  const evidence=inspectClaim(s,scope.keys,extra,syntax)
  check(extra.every(k=>k===s.claim.old),'Unbound recovery argument')
  return {...rule,...scope,...evidence,args:unique([...front.args,...back.args])}
}

export function actionValue(rule,key,value,empty){
  const type=rule.types?.get(key)
  return type?typedValue(type,value):semanticValue(value,empty)
}

export function actionValues(rule,resolve,kwargs){
  return new Map(rule.args.map(key=>[key,actionValue(rule,key,inputKey(key)?resolve(pathParts(key)):kwargs[key],false)]))
}

// Store only host-observed values. Never trust Python assertions such as
// "I created this" or an old value that did not occur in the observed row.
export function actionLedger({recordOnly=false}={}){
  const observed=[],registered=[],owners=new Set(),resources=new Set()
  const ownerKey=(name,id)=>JSON.stringify([name,id])
  const record=(s,target,values,reply,id,command)=>{
    // These responses support later data fields only, never ownership. A
    // physical ledger always uses observed queries exclusively.
    if(s.effect==='query'||recordOnly&&s.effect==='change'&&s.offline===true&&!s.phase)
      observed.push({name:s.name,target,values,reply,command,stdout:reply.stdout,code:reply.exit_code,used:new Set()})
    if(s.undo){
      if(s.state&&!reply.cleanup_skipped&&reply.exit_code===0)registered.push({name:s.name,target,resource:id})
      if(reply.cleanup_skipped)resources.delete(id)
      else if(s.claim&&!s.claim.old&&reply.exit_code===0)owners.add(ownerKey(s.name,id))
    }
  }
  async function reserve(s,rule,target,values,context){
    const id=JSON.stringify([target,rule.resource,rule.keys.map(k=>values.get(k))])
    if(s.ownedBy){
      check(owners.has(ownerKey(s.ownedBy,id)),'No successful owned creation for this resource')
      return {id}
    }
    check(!resources.has(id),'Duplicate change to an active resource')
    if(s.observer){
      const sample=observerSample(s,context.render)
      check([sample,...sample.watch].every(q=>q.command!==context.command&&q.command!==context.undo),
        'Observer collides with a mutation')
      resources.add(id)
      return {id,guard:await bindGuard({...context,s,target,values,registered,observed,sample,resource:id})}
    }
    const sample=observed.findLast(r=>r.name===s.baseline&&r.target===target&&
      [...r.values].every(([k,v])=>values.get(k)===v))
    // A refused write may mean another owner acquired the resource in
    // the meantime. A retry must observe a fresh baseline first.
    check(sample&&!sample.used.has(id),'No fresh matching baseline for this device and resource')
    const {old,absentRow,absentCodes,absentText}=s.claim
    const rows=sample.stdout.split(/[\r\n]+/)
    if(old){
      const prior=values.get(old)
      check(sample.code===0&&rows.some(row=>rule.scoped.every(k=>containsValue(row,values.get(k)))&&
        containsValue(row,prior)),'Old value is not supported by the resource baseline')
    }else if(sample.code!==0){
      check(absentCodes?.includes(sample.code)&&!sample.stdout.trim(),'The baseline did not establish absence')
    }else if(absentRow!==undefined){
      const fields=asList(absentRow).map(f=>values.get(f.slice(1,-1)).toLowerCase())
      check(!rows.some(row=>{
        const folded=row.toLowerCase()
        return fields.every(field=>folded.includes(field))
      }),'Protected resource already present')
    }else check(absentText?.includes(sample.stdout.trim()),'The baseline did not establish absence')
    sample.used.add(id)
    resources.add(id)
    return {id,guard:s.state?bindGuard({...context,s,target,values,registered,observed,sample,resource:id}):undefined}
  }
  return {record,reserve,verify:(rule,values,target)=>verifySources(rule,values,target,observed)}
}
