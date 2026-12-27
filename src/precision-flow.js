// Host-side action table. The child sees data and returns a name + named scalars.
// Only this side can bind a device, render wire text, register an undo or use SSH.
import { createHash } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { validateModule, runWorker, PY_ABI } from './precision-worker.js'
import { validateAck } from './precision-ack.js'
import { semanticFields, commandRule, actionRule, actionValues, actionLedger, actionValue } from './precision-actions.js'
import { argvCommand, argumentValues, isSafeTool } from './precision-argv.js'
import { inspectTranscript, isTranscriptReader, trackedFields } from './precision-transcript.js'
import { inspectState, expectedInstance } from './precision-state.js'
import { renderWire } from './precision-observe.js'
import { pathParts } from './precision-path.js'

const nameOK=k=>typeof k==='string' && /^[A-Za-z][\w]{0,63}$/.test(k) && !['constructor','prototype','start','wait'].includes(k)
const obj=x=>x && typeof x==='object' && !Array.isArray(x)
const only=(x,keys)=>check(obj(x)&&Object.keys(x).every(k=>keys.includes(k)), 'Unexpected action fields')
function check(ok,why){if(!ok)throw Object.assign(new Error(why),{outcome:'policy'})}
export const modern='pangea.precise/3'
export const moduleHash=source=>createHash('sha256').update(source).digest('hex')
// Compatibility only for packages issued before actions declared their effects.
export const reads=/^(show|query|get|list|status|inspect|read|check|describe|view|probe|stats|lookup|info|fetch|observe|scan|poll|report|dump|measure|sample|search|peek|verify|discover|monitor)$/
const toolsDenied=/^(sudo|su|doas|env|(?:ba|da|z|k|a|tc|c|fi|r|mk|tcl)?sh|python|pypy|node(?:js)?|cmd|powershell|pwsh|ssh|curl|eval|exec|shell|command|source|perl|ruby|php|wget|rm|dd|find|xargs|[gm]?awk|sed|lua|busybox|systemctl|git|scp|rsync|nice|nohup|timeout|time|chroot|runuser|setsid|osascript|npx|npm|deno|bun|tee|cp|mv|kill|reboot|shutdown|poweroff|mkfs|chmod|chown)[\d.]*(?:\.exe)?$/i
const undoVerbs=/^(delete|stop|remove|release|reset|restore|detach|drop|disable|clear|unbind|close|cancel|revert|undo|rollback|end|purge|free|unmap|discard|deactivate|disconnect|revoke|unmount|withdraw|unlock|unregister|abort|destroy|unreserve|unload|unset|unpublish|unpin|unlink|disarm)$/
const mutators=/^(set|add|append|apply|put|post|patch|edit|write|save|create|make|update|modify|change|replace|rename|start|enable|attach|assign|reserve|allocate|bind|open|load|activate|install|uninstall|provision|commit|register|connect|mount|map|lock|publish|arm|run|execute|exec|erase|wipe|flush|kill|restart|reboot|shutdown|reload|trigger|import|upload|push|move|copy|send|mutate|destroy|configure)$/
const unsafeKey=k=>['__proto__','constructor','prototype'].includes(k)
// Quoted dictionary keys may themselves contain spaces, braces or path punctuation.
// Only pathParts interprets the expression inside a host-bound placeholder.
const slot=/\{([A-Za-z_]\w*(?:(?:\.|\[)(?:[^{}"\s]|"(?:[^"\\]|\\.)*")+)?)\}/g
const slots=t=>[...t.matchAll(slot)].map(m=>m[1])
const inputKey=k=>k.includes('.')||k.includes('[')
const bounded=n=>Number.isSafeInteger(n)&&n>0&&n<=64
const fixedTool=k=>typeof k==='string'&&/^[A-Za-z][\w.-]*$/.test(k)&&!toolsDenied.test(k)&&!/^(?:start|open|mount)(?:\.exe)?$/i.test(k)
// A fully guarded argv change has its own fixed program and rollback. It
// cannot launch a shell or use a worker-supplied executable.
const changeTool=k=>typeof k==='string'&&/^[A-Za-z][\w.-]*$/.test(k)&&!toolsDenied.test(k)&&!/^(?:start|open)(?:\.exe)?$/i.test(k)
const mutating=word=>word.replace(/([a-z])([A-Z])/g,'$1_$2').toLowerCase().split(/[-_.:]/).some(k=>mutators.test(k)||undoVerbs.test(k))
const badOption=word=>/^(?:--?)?(?:exec|shell|command|eval|script|sudo)$/i.test(word)

// Never scan ahead for a word that happens to look like a read. Every
// non-option word before the verb must be an approved literal subcommand
// or a decimal index. Preserve that exact scope on the undo.
function legacyTemplate(t,subcommands=[],rendered=false){
  check(typeof t==='string'&&t.length<=(rendered?2048:1600)&&t.trim()===t&&/^[a-zA-Z0-9_. :=-]*$/.test(rendered?t:t.replace(slot,'X')), 'Invalid fixed action template')
  check(Array.isArray(subcommands)&&subcommands.length<=8&&subcommands.every(k=>
    fixedTool(k)&&!reads.test(k.toLowerCase())&&!mutating(k)), 'Expected fixed, non-verb subcommands')
  const args=rendered?[]:slots(t)
  const words=(rendered?t:t.replace(slot,'#')).split(/ +/)
  const tool=words[0]
  check(fixedTool(tool),'A fixed device tool and verb are required')
  let verb,scope,level=0,n=0
  const indexes=[]
  for(let i=1;i<words.length;i++){
    const word=words[i], key=word.split('=',1)[0]
    const flag=word.startsWith('-'),assignment=word.includes('=')
    if(flag||assignment){
      check(/^-{0,2}[A-Za-z_][\w.-]*$/.test(key)&&!badOption(key)&&(assignment&&!flag||!mutating(key)),
        'Require a fixed non-mutating option or assignment name')
    }else if(!verb){
      if(word==='#')indexes.push(args[n])
      else if(!/^\d+(?:[.:_-]\d+)*$/.test(word)){
        if(level<subcommands.length){
          check(subcommands[level++]===word,'Expected the approved literal subcommand chain')
        }else{
          check(/^[a-z][a-z0-9_-]*$/.test(word)&&!toolsDenied.test(word),
            'A fixed device tool and verb are required')
          verb=word
          scope=JSON.stringify([words.slice(0,i),args.slice(0,n)])
        }
      }
    }else{
      check(!mutating(word)&&!toolsDenied.test(word)&&(!reads.test(word.toLowerCase())||reads.test(verb)),
        'Ambiguous or unsafe action after '+verb)
    }
    n+=word.split('#').length-1
  }
  check(verb&&level===subcommands.length,'A fixed device tool and verb are required')
  return {verb,scope,args,indexes}
}

const each=Symbol('values'), mapKeys=Symbol('keys')
function targetPath(t){
  check(typeof t==='string'&&t.length<=800,'Invalid target path')
  // Never split a quoted dictionary key containing a literal .* or .@key.
  const marks=[...t.matchAll(/"(?:[^"\\]|\\.)*"|\.(?:\*|@key)/g)].filter(m=>m[0][0]==='.')
  const path=pathParts(t.slice(0,marks[0]?.index))
  check(path[0]==='topo'&&path.length>=2,'Target must be bound to Topo')
  const tail=[]
  for(const [i,m] of marks.entries()){
    const end=m.index+m[0].length
    if(m[0]==='.@key'){
      check(end===t.length,'Map key selector must end the target')
      tail.push(mapKeys)
    }else{
      const fields=pathParts('topo'+t.slice(end,marks[i+1]?.index)).slice(1)
      check(fields.every(k=>!Array.isArray(k)&&!unsafeKey(k)),'Only fixed fields or indices after a wildcard')
      tail.push(each,...fields)
    }
  }
  check(path.length+tail.length<=33,'Excessive target nesting')
  return {path,tail}
}
export function validateQueryTemplate(text){
  return commandRule(text,{slot,slots,fixedTool,badOption})
}
function inspectRule(s,steps,semantic,recordOnly){
  if(semantic)return actionRule(s,{slot,slots,recordOnly,fixedTool:recordOnly?isSafeTool:fixedTool,changeTool,badOption,steps})
  return legacyTemplate(s.command,s.subcommands)
}
export function compileFlow(response,deployment) {
  const {flow,actions}=response
  check(Array.isArray(actions),'Flow needs an actions array')
  const steps=actions.map(a=>{
    only(a,['name','target','record','command','subcommands','undo','undoArgv','ack','max','after','finish','skipOnExit','undoStdin',...semanticFields])
    const {undoArgv,undo:originalUndo,ack,skipOnExit,undoStdin,...fields}=a
    if(Object.hasOwn(a,'argv')){
      check(!Object.hasOwn(a,'command'),'Choose argv or command, never both')
      fields.command=argvCommand(a.argv)
    }
    if(Object.hasOwn(a,'undoArgv'))check(!Object.hasOwn(a,'undo'),'Choose undoArgv or undo, never both')
    const undo=Object.hasOwn(a,'undoArgv')?argvCommand(undoArgv):originalUndo
    check((ack===undefined&&skipOnExit===undefined&&undoStdin===undefined)||undo,'Unpaired recovery receipt')
    if(undo===undefined)return {...fields,op:'send'}
    check(typeof undo==='string'&&undo.length,'Expected one recovery command')
    const recovery={command:undo,...(undoArgv?{argv:undoArgv}:{})}
    if(undoStdin!==undefined)recovery.stdin=undoStdin
    if(ack!==undefined)recovery.ack={mode:'exact',value:ack}
    if(skipOnExit!==undefined)recovery.skipOnExit=skipOnExit
    return {...fields,op:'send',undo:recovery}
  })
  return {format:modern,deployment,abi:PY_ABI,flow,steps,...(Object.hasOwn(response,'channel')?{channel:response.channel}:{})}
}
export function inspectFlow(plan,register) {
  only(plan,['format','deployment','abi','flow','steps','channel','workspace'])
  validateModule(plan.flow)
  const {steps}=plan
  check(Array.isArray(steps)&&steps.length>0&&steps.length<=48,'Need 1..48 approved actions')
  const names=new Set(steps.map(s=>s.name))
  check(names.size===steps.length,'Duplicate actions')
  const lines=[]
  const semantic=steps.some(s=>Object.hasOwn(s,'effect'))
  const supplemental=steps.filter(s=>s.observer).length
  const structured=steps.filter(s=>s.argv||s.params||s.undo?.argv).length
  const recordOnly=inspectTranscript(plan)
  const replayOnly=recordOnly||steps.some(s=>Object.hasOwn(s,'offline'))
  if(replayOnly)check(plan.format==='pangea.precise/4'&&semantic&&steps.every(s=>s.effect!=='change'||s.offline===true),
    'Offline actions require a migration package, without mixed live writes')
  const sourceCleanup=steps.filter(s=>Object.hasOwn(s,'phase'))
  if (sourceCleanup.length) {
    // A source-managed cleanup has no crash-recovery guarantee. It has a
    // distinct, immutable replay-only lane and cannot coexist with an undo.
    check(replayOnly && sourceCleanup.every(s=>s.phase==='cleanup'&&!s.after.includes('start')) &&
      steps.every(s=>!s.undo&&!s.failureOf&&!s.ownedBy&&!s.state&&!s.observer&&
        (s.effect==='query'||s.effect==='change'&&s.offline===true)) &&
      steps.some(s=>!s.phase&&s.effect==='change') &&
      steps.every(s=>s.phase||!s.after.some(name=>sourceCleanup.some(r=>r.name===name))),
    'Source cleanup requires an isolated, terminal sequence after offline changes without host undo')
  }
  const guarded=steps.filter(s=>Object.hasOwn(s,'state')).length
  if(guarded)check(semantic&&steps.every(s=>s.effect==='query'||s.effect==='change'&&s.state&&s.undo),'All stateful changes need independent recovery')
  let writes=0
  for(const s of steps){
    only(s,['op','name','target','record','command','subcommands','undo','max','after','finish',...(semantic?semanticFields:[])])
    check(s.op==='send'&&nameOK(s.name)&&bounded(s.max)&&typeof s.target==='string'&&
      Array.isArray(s.after)&&s.after.length>0&&s.after.length<=49&&s.after.every(k=>k==='start'||names.has(k))&&
      (s.finish===undefined||typeof s.finish==='boolean'),'Each action needs a unique name, target, after list and max 1..64')
    register(targetPath(s.target).path)
    const rule=inspectRule(s,steps,semantic,recordOnly)
    if(Object.hasOwn(s,'failureOf')){
      const origin=steps.find(a=>a.name===s.failureOf)
      check(s.effect==='query'&&!s.finish&&s.max===1&&s.after.length===1&&s.after[0]===s.failureOf&&
        origin?.effect==='change'&&origin.raw&&origin.undo&&!origin.undo.skipOnExit&&origin.state?.instance&&
        s.target===origin.target&&!steps.some(a=>a.after.includes(s.name))&&
        !steps.some(a=>a!==s&&a.failureOf===s.failureOf),
        'A failure-only query needs one raw, instance-bound guarded write and must terminate in failure')
    }
    if(Object.hasOwn(s,'state'))inspectState(s,rule,steps,slots)
    const {scope,verb,args}=rule
    for(const key of args) {
      if(inputKey(key)) register(pathParts(key))
      else check(!['node','topo','request','prototype','constructor','__proto__'].includes(key),'Reserved action parameter '+key)
    }
    if(!semantic)check(!!s.undo!==reads.test(verb),'Non-read actions need paired recovery, read verbs cannot write: '+verb)
    let line='#'+(lines.length+1)+' '+s.target+' → '+s.command+' ['+s.name+' ×'+s.max+'，前序 '+s.after.join('/')+(s.finish?'，可结束':'')+']'
    if(semantic){
      line+=' · '+s.effect+(s.raw?' · 完整回执':'')
      if(s.failureOf)line+=' · 仅在 '+s.failureOf+' 失败后复用宿主状态查询'
      if(recordOnly)line+=' · 仅数据复演 '+JSON.stringify(s.record)
      if(s.argv)line+=' · argv '+JSON.stringify(s.argv)
      if(s.params)line+=' · 绑定 '+JSON.stringify(s.params)
      if(s.observer)line+=' · 独立观察 '+s.observer.command+' · 基线 '+JSON.stringify(s.observer)
      if(s.observe)line+=' · 受控观察 '+s.observe
      if(s.stdin!==undefined)line+=' · 标准输入 '+s.stdin
      if(s.state)line+=' · 写后复查 '+JSON.stringify(s.state)+' · 需宿主独占授权'
      if(s.ownedBy)line+=' · 归属创建动作 '+s.ownedBy+' · '+rule.resource
      if(s.undo?.argv)line+=' · 恢复 argv '+JSON.stringify(s.undo.argv)
      if(s.undo&&s.observer)line+=' · 资源 '+rule.resource
      if(s.phase==='cleanup')line+=' · 按原脚本条件复演清理，不含宿主崩溃恢复'
      if(s.offline)line+=' · 仅隔离复演，缺少真机变更条件'
      if(s.undo&&!s.observer&&!s.offline)line+=' · 基线 '+s.baseline+' · '+rule.resource+' · '+JSON.stringify(s.claim)
    }
    if(s.subcommands?.length)line+='\n  固定子工具 '+s.subcommands.join(' → ')+'，动作 '+verb
    if(s.undo){
      ++writes
      if(!semantic){
        only(s.undo,['command','ack'])
        const back=legacyTemplate(s.undo.command,s.subcommands)
        check(!s.after.includes('start')&&!s.finish&&back.scope===scope&&undoVerbs.test(back.verb)&&back.args.length&&back.args.every(a=>args.includes(a)),
          'Write requires an earlier read and a matching resource-bound undo, followed by observation')
      }
      if(s.undo.stdin!==undefined)line+=' · 恢复标准输入 '+s.undo.stdin
      if(s.undo.skipOnExit)line+=' · 确认未生效码 '+s.undo.skipOnExit.join(',')
      const ack=s.undo.ack
      if(ack!==undefined){
        validateAck(ack)
        if(ack.value)check(slots(ack.value).every(a=>args.includes(a)),'Expected receipt must bind only prior action parameters')
      }
      line+='\n  写入前预登记恢复 '+s.target+' → '+s.undo.command+'\n  恢复回显 '+(ack?.mode??'待验证')+' '+(ack?.value??'')
    }
    if(!lines.length)line+='\n  Python 流程 '+moduleHash(plan.flow)+' · '+plan.abi
    lines.push(line)
  }
  check(steps.some(s=>s.after.includes('start'))&&steps.some(s=>s.finish),'Require start and finish actions')
  const metrics=semantic?{semantic,...(guarded?{guarded}:{}),...(supplemental?{supplemental}:{}),...(structured?{structured}:{}),tasks:steps.filter(s=>s.effect==='task').length,owned:steps.filter(s=>s.ownedBy).length}:{}
  if(plan.workspace)lines.push(...plan.workspace.map(({kind,path,after})=>
    '原工程初始化 · '+(after?'第 '+after+' 次调用后':'首次调用前')+'创建空'+(kind==='file'?'文件':'目录')+' '+path+' · 仅记录'))
  const samples=recordOnly?trackedFields(steps).length:0
  return {lines,...(plan.workspace?{workspaceCount:plan.workspace.length}:{}),...(samples?{varyingFields:samples}:{}),...(recordOnly?{recordOnly:true}:{}),...(sourceCleanup.length?{sourceCleanup:sourceCleanup.length}:{}),...(replayOnly?{replayOnly:true}:{}),armed:writes>0,calls:steps.length,python:'flow',writes,...metrics}
}
function safeValue(v,empty=false){
  check((typeof v==='string'||Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER)&&
    ((empty&&v==='')||/^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$/.test(String(v))), 'Invalid single action value')
  check(v!=='REDACTED','Redacted action field')
  return String(v)
}
export function flowBindings(steps,resolve){
  return steps.flatMap(s=>{
    const {path,tail}=targetPath(s.target)
    let rows=[resolve(path)]
    for(const k of tail){
      const next=[]
      for(const row of rows){
        check(row&&typeof row==='object','Wildcard needs a list or dictionary')
        if(k===each||k===mapKeys){
          check(k!==mapKeys||!Array.isArray(row),'Target keys require a dictionary')
          const keys=Object.keys(row)
          check(keys.length&&next.length+keys.length<=64,'Empty or excessive target set')
          for(const key of keys){
            check(!unsafeKey(key),'Forbidden member key')
            next.push(k===mapKeys?key:row[key])
          }
        }else{
          check(Object.hasOwn(row,k)&&(Array.isArray(row)?Number.isSafeInteger(k):typeof k==='string'),'Invalid member field')
          next.push(row[k])
        }
      }
      rows=next
    }
    const result=rows.map(row=>({name:s.name,path,target:safeValue(row)}))
    check(result.every(r=>!unsafeKey(r.target)),'Forbidden target')
    check(new Set(result.map(r=>r.target)).size===result.length,'Ambiguous target set')
    return result
  })
}

// Auth material belongs to the gateway. Match credential names, not arbitrary
// substrings such as "user_count", "private_zone", "token_size" or "address".
function credentialKey(k){
  const key=k.trim().replace(/([A-Z]+)([A-Z][a-z])/g,'$1_$2').replace(/([a-z0-9])([A-Z])/g,'$1_$2')
    .toLowerCase().replace(/[\s.-]+/g,'_').replace(/_encrypted$/,'')
  return /(?:^|_)(?:password|passwd|pwd|passphrase|secret|private_?key(?:_path)?|api_?key|access_?key(?:_id)?|authorization|credentials?|user_?name|(?:api|auth|access|bearer|session|refresh|id)_?token)$/.test(key)||
    /^(?:(?:ssh|http|login|auth|admin|db)_)?(?:user|login|account|token|auth|key_path|agent_path|pass|bearer|cookie|密码|口令|密钥|私钥|凭据|用户名|账号)$/.test(key)
}
const credentialText=/-----BEGIN [ A-Z]*PRIVATE KEY|\b[a-z][\w+.-]{0,31}:\/\/[^/\s]+@|^\s*(?:bearer|basic)\s+[a-z0-9._~+/-]+=*\s*$|(?:^|[?&\s"',{])(?:password|passwd|passphrase|user[_-]?name|api[_-]?key|(?:(?:access|auth|refresh)[_-]?)?token|authorization|secret)["']?\s*[:=]\s*\S/i
export function publicData(x,depth=0){
  check(depth<40,'Excessive data nesting')
  if(Array.isArray(x))return x.map(y=>publicData(y,depth+1))
  if(obj(x))return Object.fromEntries(Object.entries(x).filter(([k])=>{
    check(!unsafeKey(k),'Forbidden input key')
    return !credentialKey(k)&&!credentialText.test(k)
  }).map(([k,v])=>[k,publicData(v,depth+1)]))
  if(typeof x==='string'&&credentialText.test(x))return null
  return x
}
export function checkResult(value,depth=0){
  check(depth<24,'Result nesting limit')
  if(value!==null&&typeof value==='object'){
    for(const [k,item] of Object.entries(value)){
      check(!['__proto__','prototype','constructor'].includes(k),'Invalid result key')
      checkResult(item,depth+1)
    }
  }else check(value===null||typeof value==='boolean'||typeof value==='string'||Number.isFinite(value)&&Math.abs(value)<=Number.MAX_SAFE_INTEGER,'Invalid value or unsafe number')
  return value
}
export async function runFlow({plan,info,ctx,bindings},{transport,signal,onSpawn,resolve}){
  const byName=new Map(plan.steps.map(s=>[s.name,s]))
  const rules=new Map()
  if(info.recordOnly)check(isTranscriptReader(transport),'进程记录只能在内置模拟器中复演')
  if(info.replayOnly)check(transport.simulated===true||transport.precisionReplay===true,'该操作仅能在隔离复演环境执行')
  const ledger=info.semantic?actionLedger({recordOnly:info.recordOnly}):null
  const ids=[],commands=[],counts=new Map(),active=new Set()
  let rejected
  let last='start',writes=0,waited=0,armed=false,attempts=0
  const word=(k,v,rule,empty=false)=>{
    if(rule.semantic)return actionValue(rule,k,v,empty)
    const value=safeValue(v,empty)
    if(rule.indexes.includes(k))check(/^\d+$/.test(value)&&Number.isSafeInteger(Number(value)),'Expected decimal prefix index '+k)
    return value
  }
  // Complete input validation before starting the worker, even when a later
  // action will be the first use of a required request parameter.
  for(const s of plan.steps){
    const rule=inspectRule(s,plan.steps,info.semantic,info.recordOnly)
    rule.dynamic=targetPath(s.target).tail.length>0
    rules.set(s.name,rule)
    for(const k of rule.args)if(inputKey(k)){
      word(k,resolve(pathParts(k)),rule,!s.undo||!slots(s.undo.command).includes(k))
    }
  }
  const action=async(name,kwargs)=>{
    signal?.throwIfAborted()
    check(obj(kwargs)&&++attempts<=100,'Action budget exceeded')
    if(name==='wait'){
      check(!rejected,'No delay after a rejected guarded change')
      only(kwargs,['ms'])
      check(last!=='start'&&Number.isInteger(kwargs.ms)&&kwargs.ms>0&&kwargs.ms<=3000&&(waited+=kwargs.ms)<=10000,'Wait exceeds budget')
      if(!transport.simulated)await delay(kwargs.ms,undefined,{signal})
      return ''
    }
    const s=byName.get(name)
    check(s&&s.after.includes(last),'Unapproved action or transition '+last+' → '+name)
    // A failed, guarded write closes the business path. The only remaining
    // action may consume its already captured postcondition once.
    if(rejected||s.failureOf)check(rejected&&!rejected.consumed&&s.failureOf===rejected.name,
      'Unexpected action after rejected change or missing failed write')
    const n=(counts.get(name)||0)+1
    check(n<=s.max&&commands.length<64,'Action count exceeded '+name)
    counts.set(name,n)
    const rule=rules.get(name)
    const {dynamic}=rule
    const keys=new Set(rule.args.filter(k=>!inputKey(k)))
    if(dynamic)keys.add('node')
    check(Object.keys(kwargs).length===keys.size&&Object.keys(kwargs).every(k=>keys.has(k)),'Unexpected or missing arguments for '+name+' need '+[...keys].join(','))
    const requested=dynamic?safeValue(kwargs.node):null
    const target=bindings.find(b=>b.name===name&&(!dynamic||b.target===requested))?.target
    check(target,'Unbound target '+name)
    const resourceKeys=new Set(s.undo?slots(s.undo.command):[])
    const values=ledger?actionValues(rule,resolve,kwargs):null
    if(ledger)ledger.verify(rule,values,target)
    if(info.recordOnly&&transport.binding)transport.binding(s.name,structuredClone(values))
    const render=t=>{
      if(info.recordOnly&&t.startsWith('{')&&t.endsWith('}')){
        const key=t.slice(1,-1)
        if(rule.types?.get(key)?.type==='spread')return values.get(key)
      }
      return t.replace(slot,(_,k,offset)=>values?values.get(k):
        word(k,inputKey(k)?resolve(pathParts(k)):kwargs[k],rule,!resourceKeys.has(k)&&offset>0&&t[offset-1]==='='))
    }
    const command=renderWire(s,render,info.recordOnly)
    check(command.length<=2048,'Command limit')
    const cmd=s.undo?renderWire(s.undo,render):null
    let sent,resource,guard
    if(!ledger){
      sent=legacyTemplate(command,s.subcommands,true)
      check(sent.verb===rule.verb,'Unexpected rendered verb')
    }else if(s.effect==='change'&&!s.offline){
      const reserved=await ledger.reserve(s,rule,target,values,{render,digest:info.digest,command,undo:cmd})
      signal?.throwIfAborted()
      resource=reserved.id
      guard=reserved.guard
    }
    const item={target,command}
    const failureProbe=!!s.undo&&plan.steps.some(q=>q.failureOf===name)
    if(failureProbe){
      const instance=String(expectedInstance(guard))
      check([...slots(s.command),...slots(s.stdin??'')].some(k=>String(values.get(k))===instance),
        'Failure recovery requires a task instance carried by the write')
      check(!guard.watch.some(w=>w.prepare&&w.expectAfter!==undefined&&w.expectAfter!==w.expectBefore),
        'A single failure probe cannot establish a changing precursor')
    }
    let undo,key
    if(s.undo){
      check(++writes<=24&&(s.offline||s.observer||commands.length),'Write budget or baseline missing')
      if(!ledger){
        const recovery=legacyTemplate(cmd,s.subcommands,true)
        check(recovery.scope===sent.scope&&undoVerbs.test(recovery.verb),'Unexpected recovery scope or verb')
      }
      key=JSON.stringify([target,cmd])
      check(!active.has(key)&&cmd.length<=2048,'Duplicate recovery or command limit')
      active.add(key)
      const receipt=s.undo.ack
      const ack=receipt?.value?{mode:receipt.mode,value:render(receipt.value)}:receipt
      validateAck(ack)
      undo={target,command:cmd,...(ack?{ack}:{})}
      if(guard)undo.guard=guard
      if(s.undo.skipOnExit)undo.skipOnExit=s.undo.skipOnExit
    }
    commands.push({name,target,write:!!undo,...(s.phase?{phase:s.phase}:{}),...(ledger?{effect:s.effect}:{})})
    transport.record?.(name)
    let reply
    try{
      const options=s.raw||s.phase?[{raw:!!s.raw,...(s.phase?{phase:s.phase}:{}),...(failureProbe?{failureProbe}:{})}]:[]
      if(info.recordOnly){
        const process={argv:argumentValues(s,render,true),input:s.stdin===undefined?null:render(s.stdin),record:s.record}
        reply=await transport.frame({...item,process},...options)
      }else if(undo){
        armed=true
        if(transport.write)reply=await transport.write(item,undo,...options)
        else{await transport.arm([undo]);reply=await transport.send(item,...options)}
      }else if(s.failureOf){
        const {probe}=rejected
        check(rejected.target===target&&rejected.command===command,'Failure query differs from registered observer')
        rejected.consumed=true
        if(transport.simulated)reply=await transport.send(item,{raw:!!s.raw,failureRead:true})
        else{
          check(probe?.target===target&&probe.command===command&&probe.command_id,'Missing verified failure observation')
          reply=probe
        }
      }else reply=await transport.send(item,...options)
      check(typeof reply.stdout==='string'&&reply.stdout.length<=65536,'Missing or excessive device reply')
      // Never silently change output seen by a parser. Fail before handing a
      // credential-bearing reply to the child, and still unwind armed writes.
      check(!credentialText.test(reply.stdout),'Device reply contains credential material')
      if(ledger){
        const {stdout,stderr='',exit_code=0}=reply
        check(!reply.blocked&&!reply.timed_out&&!reply.error&&!reply.aborted&&!reply.stdout_truncated&&!reply.stderr_truncated,
          'Incomplete device response')
        check(typeof stderr==='string'&&stderr.length<=65536&&!credentialText.test(stderr),'Invalid device diagnostics')
        check(Number.isInteger(exit_code)&&exit_code>=0&&exit_code<=255,'Invalid device status')
        if(reply.cleanup_skipped){
          check(s.undo?.skipOnExit?.includes(exit_code),'Unexpected skipped recovery')
          active.delete(key)
        }
        if(failureProbe&&exit_code!==0)rejected={name,target,command:guard.probe,probe:reply.failure_probe}
        ledger.record(s,target,values,{stdout,stderr,exit_code,cleanup_skipped:reply.cleanup_skipped},resource,command)
        if(exit_code!==0&&!s.raw)throw Error('Device command failed: '+exit_code)
        if(s.raw)reply={stdout,stderr,exit_code,command_id:reply.command_id}
      }
    }catch(e){if(s.phase==='cleanup')e.outcome='recovery';else e.outcome??='transport';throw e}
    if(reply.command_id)ids.push(reply.command_id)
    last=name
    return s.raw?{stdout:reply.stdout,stderr:reply.stderr,exit_code:reply.exit_code}:reply.stdout
  }
  let failed
  try{
    const result=await runWorker({source:plan.flow,mode:'flow',topo:publicData(ctx.topo),request:publicData(ctx.request),action,signal,onSpawn})
    check(!rejected,'Cannot report success after a rejected guarded change')
    check(byName.get(last)?.finish&&obj(result),'Flow ended before approved observation or missing result object')
    return {digest:info.digest,result:checkResult(result),command_ids:ids,actions:commands}
  }catch(e){
    if(e.outcome==='recovery'&&!commands.some(row=>row.phase==='cleanup'))e.outcome='invalid'
    failed=e;throw e
  }
  finally{
    if(armed)try{await transport.cleanup()}catch(err){
      if(failed)err.cause=failed
      throw err
    }
  }
}
