// Typed argument boundaries are enforced on the host. The isolated program
// requests an action and supplies data. It cannot construct a shell command.
import {localeArguments} from './precision-locale.js'
const has=(obj,key)=>Object.hasOwn(obj,key)
const shape=(item,keys)=>item&&typeof item==='object'&&!Array.isArray(item)&&Object.keys(item).every(k=>keys.includes(k))
const input=key=>key.includes('.')||key.includes('[')
const identifier=s=>typeof s==='string'&&/^[A-Za-z0-9_][A-Za-z0-9_.:+@%-]{0,255}$/.test(s)
const paths=new Set(['device','path'])
const metadata=/^(cat|ls|test|readlink|realpath|head|tail|stat)(?:\.exe)?$/i
const launchers=/^(?:env|busybox|toybox|command|exec|dash|sh|ash|bash|zsh|csh|tcsh|ksh|fish|tclsh|wish|perl|ruby|irb|php|lua|luajit|nodejs|node|pythonw?|pypy|jython|Rscript|java|js|deno|bun|screen|tmux|vi|vim|nvim|less|more|expect|at|batch|nohup|chroot|unshare|nsenter|xargs|parallel|pwsh|powershell|cmd|mshta|wscript|cscript)[\d.]*(?:\.exe)?$/i
const executableFlag=/^--?(?:exec(?:ute)?|shell|command|cmd|eval|sudo|run-command|invoke|interpreter)$/i
export const isSafeTool=tool=>typeof tool==='string'&&/^[A-Za-z][\w.-]*$/.test(tool)&&!launchers.test(tool)&&!metadata.test(tool)
function check(ok,why){
  if(!ok)throw Object.assign(new Error(why),{outcome:'policy'})
}

export const ARGV_GUIDE=[
  'For an original fixed locale delta use the exact env prefix reported by probe e.g. argv:["env","LANG=C","utility","view","{request.item}"], including undo and observation. No dynamic environment or other launcher.',
  'Use params:{"request.item":{"type":"label"}} on structured argv for names containing spaces, quotes or Unicode. One whole argument each on the request, change, recovery and observation. Host applies POSIX quoting. Use separate templates when optional flags are absent.',
  'For flow actions prefer argv:["utility","--flag","{request.item}"] INSTEAD of command. Use undoArgv:[...] instead of undo for recovery. One original token per element, no additional quoting or shell syntax. All switches must be constant. Keep empty or spaced arguments as individual array items. Preserve the original argv exactly. Use observe, not argv, for metadata reads.',
  'For typed action arguments use params keyed by EXACT placeholder names, without braces, e.g. {"request.source":{"type":"device"},"entry":{"type":"path","root":"/srv/pool","from":"scan","field":"PATH"}}. Do not strip absolute paths, invent prefixes or put actual machine paths in the program. Device is an absolute device name. Path requires a fixed, bounded absolute directory root. Bind these as whole tokens or entire assignment values. Paths do not authorize real targets.',
  'Use request or topo references for direct inputs. For a computed device, path or resource parameter the host requires from, the earlier query action name on this target. The value must occur verbatim in its last successful complete reply as a token or JSON value. Optional field names its exact key in key=value or JSON output. For iteration use act("read",entry=selected_value). Other types: id, uint (optional min,max), enum or list (required values: array of allowed strings, list becomes one comma-separated argument), text (single simple spaced argument with argv). Default bare placeholders are safe single scalar tokens. Never encode a program, shell or variable option as data.',
].join('\n')

// Quotes in data are escaped only here. Commands never interpolate raw Python text.
const wire=w=>w&&/^[A-Za-z0-9_.:,=+@%/-]+$/.test(w)?w:"'"+w.replaceAll("'","'\"'\"'")+"'"
export const shellJoin=tokens=>tokens.map(wire).join(' ')
export function processTokens(event){
  const {PATH,...env}=event.env||{}
  return [...localeArguments(env),...event.portableArgv]
}
export function stripLocale(argv){
  if(argv[0]!=='env')return argv
  const vars=Object.create(null)
  let index=1
  while(index<argv.length&&argv[index].includes('=')){
    const arg=argv[index++],split=arg.indexOf('=')
    vars[arg.slice(0,split)]=arg.slice(split+1)
  }
  const canonical=localeArguments(vars)
  check(index===canonical.length&&index<argv.length&&canonical.every((v,k)=>v===argv[k])&&
    /^[a-zA-Z][\w.-]*$/.test(argv[index])&&!launchers.test(argv[index])&&!metadata.test(argv[index]),
    'Expected a canonical fixed locale prefix followed by one executable')
  return argv.slice(index)
}
export function argvCommand(argv){
  check(Array.isArray(argv)&&argv.length>=1&&argv.length<=96&&argv.every(s=>typeof s==='string'&&s.length<=1024),
    'Expected a bounded array of argument templates')
  return argv.join(' ')
}
export function inspectArgv(action,{slot,slots,fixedTool,badOption,recordOnly=false}){
  const {argv,command}=action
  check(command===argvCommand(argv)&&command.length<=1600&&!has(action,'observe'),'Inconsistent argv and command')
  const [tool,...args]=stripLocale(argv)
  check(fixedTool(tool)&&!metadata.test(tool)&&!launchers.test(tool),'Expected a fixed executable or typed metadata observation')
  for(const template of args){
    const word=template.replace(slot,'#')
    const alphabet=recordOnly?/^[\p{L}\p{N}\p{M}#_. :,=+@%/?~!\[\]-]*$/u:/^[A-Za-z0-9#_. :,=+@%/-]*$/
    check(!template.replace(slot,'').includes('#')&&alphabet.test(word)&&
      !/(^|[=/])\.\.(\/|$)/.test(word),'Invalid argument template')
    const key=word.split('=',1)[0]
    if(word.startsWith('-')){
      check(!key.includes('#')&&!key.includes(' ')&&!executableFlag.test(key),'Unsafe or dynamic option')
      // A reviewed, fixed mode switch is distinct from a payload. Never
      // accept executable assignments here, even with literal data.
      if(badOption(key))check(word===key&&/^--[A-Za-z]+$/.test(key),'Unsafe option assignment')
    }
    check(!word.includes('=')||!key.includes('#')||(recordOnly&&!word.startsWith('-')&&key.includes('?')),'Dynamic assignment key')
  }
  return {tool,args:[...new Set(args.flatMap(slots))]}
}
export function argumentValues(action,render,recordOnly=false){
  const result=action.argv.flatMap((arg,i)=>{
    const value=render(arg)
    if(Array.isArray(value)){
      const spec=action.params?.[arg.slice(1,-1)]
      check(recordOnly&&i>0&&arg.startsWith('{')&&arg.endsWith('}')&&spec?.type==='spread',
        'Only a bounded positional field in an inert process record can expand')
      return typedValue(spec,value)
    }
    const alphabet=recordOnly?/^[\p{L}\p{N}\p{M}_. '":,=+@%/?~!\[\]-]*$/u:/^[\p{L}\p{N}\p{M}_. '":,=+@%/-]*$/u
    check(typeof value==='string'&&value.length<=1024&&alphabet.test(value)&&
      !/(^|[=/])\.\.(\/|$)/.test(value)&&(!i||!value.startsWith('-')||arg.startsWith('-')),
      'Unsafe rendered argument')
    return [value]
  })
  check(result.length<=96,'Too many expanded process arguments')
  return result
}
export function renderArgv(action,render,recordOnly=false){
  return shellJoin(argumentValues(action,render,recordOnly))
}

function absolute(path){
  return typeof path==='string'&&path.startsWith('/')&&path.length<=768&&path.split('/').length<=33&&
    path.slice(1).split('/').every(k=>/^[a-zA-Z0-9_][a-zA-Z0-9_.:+@,%=-]{0,159}$/.test(k))
}
const restricted=/^\/(?:dev|sys|proc|etc|home|Users|root|bin|sbin|boot|lib\d*|usr|run\/secrets)(?:\/|$)/i
const privatePath=/(?:^|\/)(?:password|passwd|secret|credentials?|shadow|private|keyring|token|auth|mem|kmem|port|fd|stdin|stdout|stderr|core|kcore)(?:[./_-]|$)/i

export function inspectParams(s,rule,{steps,slots,recordOnly=false}){
  if(!has(s,'params'))return rule
  const p=s.params
  if(!s.observe)for(const action of [s,s.undo].filter(Boolean)){
    check(!metadata.test(action.command.split(' ')[0]),'Use typed metadata operations for file access')
  }
  check(p&&typeof p==='object'&&!Array.isArray(p)&&Object.keys(p).length>0,'Expected a parameter map')
  const types=new Map()
  for(const [key,t] of Object.entries(p)){
    if(t?.type==='spread'){
      check(recordOnly&&Array.isArray(s.argv)&&shape(t,['type','min','max'])&&input(key)&&
        s.argv.filter(token=>token==='{'+key+'}').length===1&&
        s.argv.every((token,i)=>!slots(token).includes(key)||(i>0&&token==='{'+key+'}'))&&
        (!s.stdin||!slots(s.stdin).includes(key))&&
        Number.isSafeInteger(t.min??1)&&Number.isSafeInteger(t.max??32)&&
        (t.min??1)>=0&&(t.min??1)<(t.max??32)&&(t.max??32)<=64,'A spread needs one whole input slot in a process transcript and bounds 0..64')
      types.set(key,t)
      continue
    }
    check(rule.args.includes(key)&&shape(t,['type','from','field','root','values','min','max'])&&
      ['id','resource','device','path','text','label','enum','list','uint'].includes(t.type),'Unknown or unused parameter type')
    const isPath=paths.has(t.type)
    check(!isPath&&t.type!=='resource'||input(key)||has(t,'from'),'A computed resource or path must name its query source')
    if(has(t,'from')){
      const source=steps.find(a=>a.name===t.from)
      const receipt=recordOnly&&source?.effect==='change'&&source.offline===true&&!source.phase&&
        !input(key)&&['id','resource','label','uint'].includes(t.type)
      check(source&&source!==s&&source.target===s.target&&(source.effect==='query'||receipt),
        'Expected a query on the same target as the parameter source, or a prior creation receipt for an inert transcript')
    }
    if(has(t,'field'))check(has(t,'from')&&typeof t.field==='string'&&/^[A-Za-z_][\w.-]{0,127}$/.test(t.field),'Invalid parameter source field')
    if(t.type==='path')check(absolute(t.root)&&!restricted.test(t.root)&&!privatePath.test(t.root),'A path needs a bounded safe root')
    else check(!has(t,'root')||t.type==='device'&&t.root==='/dev','Unexpected parameter root')
    if(['list','enum'].includes(t.type))check(Array.isArray(t.values)&&t.values.length>0&&t.values.length<=128&&
      t.values.every(identifier)&&new Set(t.values).size===t.values.length,'Expected a closed set of item values')
    else check(!has(t,'values'),'Unexpected values')
    if(t.type==='uint'){
      check([t.min??0,t.max??Number.MAX_SAFE_INTEGER].every(v=>Number.isSafeInteger(v)&&v>=0)&&
        (t.min??0)<=(t.max??Number.MAX_SAFE_INTEGER),'Invalid integer range')
    }else check(!has(t,'min')&&!has(t,'max'),'Unexpected parameter bounds')
    if(isPath||t.type==='text'||t.type==='label'){
      if(t.type==='label')check(input(key)||has(t,'from'),'Labels require a request, Topo or source query')
      check(t.type!=='text'||s.effect==='query','Free text is limited to structured queries')
      const probes=s.observer?[s.observer,...(s.observer.prepare??[]),...(s.observer.watch??[])]:[]
      for(const op of [s,s.undo,...probes].filter(Boolean)){
        for(const arg of op.argv??op.command.split(' ')){
          if(!slots(arg).includes(key))continue
          const whole='{'+key+'}'
          check((arg===whole||t.type!=='label'&&arg.slice(arg.indexOf('=')+1)===whole)&&
            (t.type!=='label'||op.argv&&!op.stdin)&&
            (t.type!=='text'||op.argv&&!op.stdin),'Bind a whole typed argument, never splice a path or free text')
        }
        check(!has(op,'stdin')||!slots(op.stdin).includes(key),'A typed path or text must be an argv argument')
      }
    }
    types.set(key,t)
  }
  return {...rule,types}
}

export function typedValue(t,value){
  if(t.type==='spread'){
    check(Array.isArray(value)&&value.length>=(t.min??1)&&value.length<=(t.max??32),
      'Expected an array with the declared number of positional arguments')
    return Array.from(value,v=>typedValue({type:'label'},v))
  }
  if(t.type==='device'||t.type==='path'){
    check(absolute(value)&&!privatePath.test(value)&&value.startsWith((t.root??'/dev')+'/'),'Path is outside its declared root or malformed')
  }else if(t.type==='uint'){
    check(['string','number'].includes(typeof value)&&/^(?:0|[1-9]\d*)$/.test(String(value))&&Number.isSafeInteger(Number(value))&&
      Number(value)>=(t.min??0)&&Number(value)<=(t.max??Number.MAX_SAFE_INTEGER),'Expected unsigned integer in range')
  }else if(t.type==='list'){
    check(Array.isArray(value)&&value.length>0&&value.length<=64&&value.every(v=>t.values.includes(v)),'Unknown list element')
    value=value.join(',')
    check(value.length<=512,'List too long')
  }else if(t.type==='enum')check(t.values.includes(value),'Unexpected enum value')
  else if(t.type==='label')check(typeof value==='string'&&value.length<=256&&value.trim()===value&&
    /^[\p{L}\p{N}_][\p{L}\p{N}\p{M}_. '":,+@%-]*$/u.test(value),'Expected a bounded resource label')
  else if(t.type==='text')check(typeof value==='string'&&value.length<=256&&/^(?:[a-zA-Z0-9_][a-zA-Z0-9_. ,:+@%-]*)?$/.test(value),
    'Expected bounded text argument')
  else check(identifier(value),'Expected identifier')
  check(value!=='REDACTED','Redacted parameter')
  return String(value)
}

// An exact scalar field, not a substring of a second field. Do not promote
// a stale success when a later query failed, or cross the target boundary.
function inReply(raw,field,value){
  const text=raw.trim()
  if(/^[\[{]/.test(text)){
    let data
    try {data=JSON.parse(text)}catch{return false}
    const todo=[{item:data}]
    let keys=0,found=false
    while(todo.length){
      const {item,k}=todo.pop()
      if(item&&typeof item==='object'){
        if(!Array.isArray(item))keys+=Object.keys(item).length
        for(const [name,v] of Object.entries(item))todo.push({item:v,k:name})
      }else if((!field||field===k)&&(typeof item==='string'||Number.isSafeInteger(item))&&String(item)===value)found=true
    }
    // Duplicate keys are ambiguous evidence even if the final value matches.
    const lexical=text.replace(/"(?:\\.|[^"\\])*"/g,'')
    return found&&(lexical.match(/:/g)||[]).length===keys&&!/[.eE]/.test(lexical.replace(/\b(?:true|false|null)\b/g,''))
  }
  let foundToken=false
  for(const line of text.split(/\r?\n/)){
    const tokens=line.matchAll(/(?:^|\s)(?:([\w.-]+)=)?(?:"([^"]*)"|'([^']*)'|([^\s"']+))(?=\s|$)/g)
    let count=0,match=false,end=0
    for(const m of tokens){
      if(line.slice(end,m.index).trim())return false
      end=m.index+m[0].length
      if(field&&field!==m[1])continue
      count++
      if((m[2]??m[3]??m[4])===value)match=true
    }
    if(line.slice(end).trim()||field&&count>1)return false
    if(match)foundToken=true
  }
  return foundToken
}
export function verifySources(rule,values,target,observed){
  for(const [key,t] of rule.types??[]){
    if(!t.from)continue
    const sample=observed.findLast(r=>r.name===t.from&&r.target===target)
    check(sample?.code===0&&!sample.reply.stderr?.trim()&&inReply(sample.stdout,t.field,values.get(key)),
      'Typed parameter not supported by latest complete source query or recorded receipt '+t.from)
  }
}

