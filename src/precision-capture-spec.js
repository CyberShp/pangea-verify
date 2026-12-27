// Only original-side process captures may carry a local preparation adapter.
const name = k => typeof k==='string' && /^[\p{XID_Start}_]\p{XID_Continue}*$/u.test(k) &&
  !k.startsWith('__') && k!=='prototype' && k!=='constructor'
const record = o => o && typeof o==='object' && !Array.isArray(o)
const path = s => typeof s==='string' && s.length<=512 && s.split('.').every(name)
const field = k => Number.isSafeInteger(k) || (typeof k==='string' && k.length<=128 &&
  !k.startsWith('__') && !['prototype','constructor'].includes(k))
function check(ok,reason) { if(!ok)throw new Error('Reference binding: '+reason) }
function only(obj,keys){
  check(record(obj)&&Object.keys(obj).every(k=>keys.includes(k)), 'expected fields '+keys.join(', '))
}
function argumentsOf(call,inputs,depth=0){
  only(call,depth?['$new','args','kwargs']:['args','kwargs'])
  if(depth)check(name(call.$new),'use a project class visible in the entry module')
  const {args=[],kwargs={}}=call
  check(Array.isArray(args)&&record(kwargs)&&Object.keys(kwargs).every(name),'invalid args or kwargs')
  for(const item of [...args,...Object.values(kwargs)])tree(item,inputs,depth+1)
}
function tree(value,inputs,depth){
  check(depth<=10,'input or reply structure too deep')
  if(Array.isArray(value)){
    value.forEach(x=>tree(x,inputs,depth+1))
  }else if(record(value)){
    if(inputs && Object.hasOwn(value,'$new'))return argumentsOf(value,inputs,depth)
    if(inputs && Object.hasOwn(value,'$path')){
      const p=value.$path
      only(value,['$path'])
      return check(Array.isArray(p)&&p.length>=2&&p.length<=24&&['$topo','$request'].includes(p[0])&&
        p.slice(1).every(field),'expected a path starting at $topo or $request')
    }
    if(inputs && Object.hasOwn(value,'$attrs')){
      only(value,['$attrs'])
      check(record(value.$attrs)&&Object.keys(value.$attrs).every(name),'invalid context attributes')
      value=value.$attrs
    }
    check(Object.keys(value).every(field),'invalid mapping key')
    Object.values(value).forEach(x=>tree(x,inputs,depth+1))
  }else{
    const refs=inputs?['$topo','$request','$wire']:['$stdout','$bytes','$stderr','$status']
    check(refs.includes(value),'use only '+refs.join(', ')+' as leaf values')
    if(value==='$wire')inputs.wire=true
  }
}
function moduleFile(module,files){
  const stem=module.replaceAll('.','/')
  const pkg=stem+'/__init__.py'
  return files?.has(pkg)?pkg:stem+'.py'
}
export function captureEntryFile(entry,boundary,files){
  check(path(entry)&&entry.includes('.'),'invalid entry path')
  const module=boundary.entryModule??entry.slice(0,entry.lastIndexOf('.'))
  check(path(module)&&entry.startsWith(module+'.'),'entryModule must be a prefix of entry')
  check(!boundary.init||entry.slice(module.length+1).includes('.'),'init requires a class method')
  if(boundary.process && boundary.root && boundary.root!=='.'){
    const prefix=boundary.root+'/'
    const stem=module.replaceAll('.','/')
    return prefix+stem+(files.has(prefix+stem+'/__init__.py')?'/__init__.py':'.py')
  }
  return moduleFile(module,files)
}
export function captureBinding(entry,b,files){
  validateCapture(b)
  const entryFile=captureEntryFile(entry,b,files)
  if(b.process)return {entryFile,endpoint:entryFile,terminal:'subprocess.Popen'}
  const terminal=b.adapter?entry.slice(0,entry.lastIndexOf('.'))+'.'+b.path:
    b.callback?entry+'.callback':b.module+'.'+b.path
  const endpoint=b.adapter||b.callback?entryFile:moduleFile(b.module,files)
  const endpoints=b.extra?.map(x=>b.adapter?entryFile:moduleFile(x.module,files))||[]
  return {entryFile,endpoint,terminal,...(endpoints.length?{endpoints:[...new Set(endpoints)]}:{})}
}
function processSpec(b) {
  let constructors=0
  only(b,['process','entryModule','root','target','init','invoke','lifecycle','errors','cleanupFrames','prepare','workspace'])
  if(Object.hasOwn(b,'workspace'))check(b.workspace==='private','only a private setup workspace is supported')
  check(b.process===true&&Array.isArray(b.target)&&b.target.length>=2&&b.target.length<=32&&
    b.target[0]==='$topo'&&b.target.every(field),'process target must be a scalar path from $topo')
  if(b.root!==undefined)check(b.root==='.'||typeof b.root==='string'&&b.root.split('/').every(k=>/^[\w.-]+$/.test(k)&&!['.','..'].includes(k)),'root must be a relative source directory')
  if(b.entryModule!==undefined)check(path(b.entryModule),'invalid package or module')
  if(b.prepare!==undefined)check(typeof b.prepare==='string'&&b.prepare.trim()&&b.prepare.length<=8192&&
    !b.prepare.includes('\0'),'prepare must be bounded Python source')
  if(b.errors!==undefined)check(record(b.errors)&&Object.entries(b.errors).every(([key,value])=>
    path(key)&&['parse','transport','recovery','condition'].includes(value)),'invalid exception mapping')
  if(b.cleanupFrames!==undefined)check(Array.isArray(b.cleanupFrames)&&b.cleanupFrames.every(path),'invalid cleanup frames')
  function value(x,n=0){
    check(n<=10,'nested input is too deep')
    if(Array.isArray(x))x.forEach(a=>value(a,n+1))
    else if(record(x)){
      if(Object.hasOwn(x,'$path'))return tree(x,{},0)
      if(Object.hasOwn(x,'$prepared')){
        only(x,['$prepared'])
        return check(b.prepare&&name(x.$prepared),'expected a prepared context name')
      }
      if(Object.hasOwn(x,'$new')){
        only(x,['$new','args','kwargs'])
        check(++constructors<=16&&path(x.$new)&&x.$new.split('.').length<=8,
          'use at most 16 project constructors visible from the entry module')
        return invoke({args:x.args??[],kwargs:x.kwargs??{}},n+1)
      }
      check(Object.keys(x).every(k=>name(k)),'use named argument fields and $path for inputs')
      Object.values(x).forEach(a=>value(a,n+1))
    }else if(typeof x==='string')check(!x.startsWith('$')||['$topo','$request'].includes(x),'invalid input reference')
    else check(x===null||['boolean','number'].includes(typeof x),'expected JSON argument')
  }
  function invoke(spec,n=0) {
    if(spec===undefined)return
    only(spec,['args','kwargs'])
    check(Array.isArray(spec.args??[])&&record(spec.kwargs??{}),'invalid argument vector')
    value(spec,n)
  }
  invoke(b.init);invoke(b.invoke)
  if(b.lifecycle!==undefined){
    only(b.lifecycle,['receiver','use','cleanup','release'])
    if(b.lifecycle.release!==undefined)check(b.lifecycle.release==='source','unknown source release mode')
    const receiver=b.lifecycle.receiver??'owner'
    check(!b.cleanupFrames||receiver==='context'&&b.cleanupFrames.length===1&&name(b.cleanupFrames[0]),
      'only a native context may identify its own release on failed entry')
    check(['owner','result','context'].includes(receiver),'invalid lifecycle receiver')
    if(receiver==='context')check(!Object.hasOwn(b.lifecycle,'cleanup'),'context uses only native __exit__')
    if(receiver==='result')check(b.lifecycle.cleanup?.length===1,'returned object needs one paired release')
    for(const group of receiver==='context'?[b.lifecycle.use]:[b.lifecycle.use,b.lifecycle.cleanup]){
      check(Array.isArray(group)&&group.length&&group.length<=12,'need use and cleanup invocations')
      for(const step of group){
        if(group===b.lifecycle.use&&Object.hasOwn(step,'property')){
          only(step,['property'])
          check(path(step.property)&&step.property.split('.').length<=8,'read an original property, followed only by data fields')
          continue
        }
        only(step,['method','invoke'])
        check(name(step.method),'use a method on the same object or module')
        invoke(step.invoke)
      }
    }
  }
  check(JSON.stringify(b).length<=32768,'excessive process invocation')
  return b
}
export function validateCapture(b){
  if(Object.hasOwn(b??{},'process'))return processSpec(b)
  const callback=b?.callback===true, adapted=Boolean(b?.adapter)
  if(adapted) {
    const a=b.adapter
    only(a,['globals','instance','setup','teardown','process','errors','strip','cleanupFrames'])
    check(!callback&&path(b.path)&&JSON.stringify(a).length<=32768,'invalid adapter path or size')
    for(const map of [a.globals,a.instance,a.errors])if(map!==undefined)
      check(record(map)&&Object.keys(map).every(path),'adapter mappings need dotted names')
    for(const out of Object.values(a.errors||{}))
      check(['condition','parse','transport','recovery'].includes(out),'invalid adapter error')
    for(const field of ['strip','cleanupFrames'])if(a[field]!==undefined)
      check(Array.isArray(a[field])&&a[field].every(path),'invalid '+field+' names')
    if(a.process!==undefined){
      only(a.process,['check','error'])
      check(path(a.process.error)&&(!Object.hasOwn(a.process,'check')||name(a.process.check)),'invalid process error binding')
    }
    for(const list of [a.setup,a.teardown])if(list!==undefined) {
      check(Array.isArray(list)&&list.length<=32,'expected setup/teardown calls')
      for(const spec of list) {
        only(spec,['path','args','kwargs','when','each','save'])
        check(path(spec.path)&&(!Object.hasOwn(spec,'save')||name(spec.save)),'invalid setup/teardown method')
      }
    }
    for(const spec of [b.init,b.invoke])if(spec!==undefined)only(spec,['args','kwargs'])
  }
  only(b,['target','command','phase','reply','keywords','entryModule','init','invoke','extra','observe','stdin',
    ...(adapted?['adapter','path']:callback?['callback','async']:['module','path'])])
  if(Object.hasOwn(b,'extra')){
    check(!callback&&Array.isArray(b.extra)&&b.extra.length>=1&&b.extra.length<=16,'expected 1..16 extra terminals, no callback')
    const keys=new Set([(adapted?'instance':b.module)+'.'+b.path])
    for(const x of b.extra){
      only(x,['path','target','command','phase','reply','observe','stdin',adapted?'scope':'module'])
      if(adapted)check(['instance','global'].includes(x.scope??'instance'),'expected instance or global terminal')
      const key=(adapted?x.scope??'instance':x.module)+'.'+x.path
      check(!keys.has(key),'duplicate terminal')
      keys.add(key)
      if(!adapted)check(Object.hasOwn(x,'phase')===Object.hasOwn(b,'phase'),'provide phases on all terminals or none')
      const {scope,...fields}=x
      validateCapture(adapted?{...fields,adapter:{}}:fields)
    }
  }
  if(callback)check(!Object.hasOwn(b,'async')||typeof b.async==='boolean','async must be boolean')
  else if(!adapted)check(path(b.module)&&path(b.path),'invalid module or method path')
  if(Object.hasOwn(b,'entryModule'))check(path(b.entryModule),'invalid entryModule')
  function argPath(p){
    check(Array.isArray(p)&&p.length>0&&p.length<=24&&(name(p[0])||adapted&&p[0]==='$topo'&&p.length>=2)&&p.every(field),'expected formal argument path')
    if(callback)check(p[0]==='args'&&Number.isSafeInteger(p[1])||p[0]==='kwargs'&&name(p[1]),
      'callback paths start with ["args",index] or ["kwargs","name"]')
  }
  argPath(b.target)
  if(adapted)check(['$topo','args','kwargs'].includes(b.target[0])&&!b.keywords,'adapter target requires $topo, args, kwargs')
  if(Object.hasOwn(b,'phase'))argPath(b.phase)
  if(Object.hasOwn(b,'stdin')){
    argPath(b.stdin)
    check(!adapted||['args','kwargs'].includes(b.stdin[0]),'standard input must come from terminal arguments')
  }
  if(Object.hasOwn(b,'observe')){
    check(!Object.hasOwn(b,'stdin')&&Array.isArray(b.command)&&
      ['read','list','glob','exists','islink','readlink','realpath'].includes(b.observe),
      'expected one metadata observation path without stdin')
  }
  if(adapted)for(const p of Array.isArray(b.command)?[b.command]:(b.command?.parts??[]))
    check(['args','kwargs'].includes(p?.[0]),'fixture command must come exclusively from terminal arguments')
  if(Array.isArray(b.command))argPath(b.command)
  else {
    only(b.command,['parts','join'])
    const {parts,join=' '}=b.command
    check([' ','','shell'].includes(join)&&Array.isArray(parts)&&parts.length>=1&&parts.length<=32,'invalid command parts or join')
    parts.forEach(argPath)
  }
  if(Object.hasOwn(b,'keywords')){
    check(!b.invoke&&Array.isArray(b.keywords)&&b.keywords.length===2&&b.keywords.every(name)&&
      b.keywords[0]!==b.keywords[1],'use two keyword names or invoke')
  }
  const inputs={wire:false}
  if(!adapted)for(const rule of ['init','invoke']) if(Object.hasOwn(b,rule))argumentsOf(b[rule],inputs)
  check(callback===inputs.wire,'callback:true requires $wire in invoke or init, and vice versa')
  if(['file','lines','link','boolean'].includes(b.reply)){
    const valid={file:['read'],lines:['list','glob'],link:['readlink','realpath'],boolean:['islink','exists']}
    check(valid[b.reply].includes(b.observe),'reply requires matching observation')
  } else if(Object.hasOwn(b,'reply')&&!['text','bytes','mapping','tuple'].includes(b.reply)){
    tree(b.reply,null,0)
    const carriesBody = v=>typeof v==='string'?v==='$stdout'||v==='$bytes':Object.values(v).some(carriesBody)
    check(carriesBody(b.reply),'reply must include the original body')
  }
  return b
}
export const CAPTURE_SPEC = [
  'If the original module import or receiver constructor needs to CREATE empty paths under the project, use process:true with workspace:"private" INSIDE boundary. This requests a disposable supervised clone per sample with no host access. Only new empty files and directories during original initialization are permitted. Use channel:"transcript" for the final answer. Do not name files or prescribe any contents, skip setup, inject classes or use working directories outside the project. No business writes. Host observes the exact preparation itself. Use ordinary process:true otherwise.',
  'If several real terminals are used, supply boundary.extra:[{module,path,target,command,reply,...}] in addition to the primary terminal (the review terminal name). Read every defining file. In adapter mode use boundary.extra with path relative to self or scope:"global" for module globals like os.path.exists. No module in adapter mode. Reply vectors are chronological across all terminals. Name all actual transports. Preserve standard input by setting boundary.stdin to its argument path, e.g. ["kwargs","input"] or ["stdin"]; omitted optional kwargs and None mean no stdin. Explicit standard input must never be silently dropped.',
  'For file observations set observe: read/list/glob/exists/islink/readlink/realpath, command to the original path argument selector, reply to text/file (read-only text open), lines (splitlines), boolean (exit 0 true, exit 1 false; pass a reply object), or link (trim newline). Example adapter extra {"scope":"global","path":"os.path.exists","target":["$topo","host"],"command":["args",0],"observe":"exists","reply":"boolean"}. In flow use an action with effect:"query", observe and command:"/sys/class/{group}/{item}/state" (absolute path template, each placeholder binds ONE component, NO shell), act returns stdout or raw:true receipt. Observation roots are target /sys/{class,devices,block,bus}/ for kernel metadata and /dev/{disk,mapper}/ for metadata only. Glob supports bounded * components. Use stdin or undoStdin templates on flow commands for single-line alphanumeric text, no quotes or pipe in command. Wire rendering of a command with stdin is automatic.',
  'Use the public decorated callable, including package exports: for pkg/__init__.py exporting run use entry "pkg.run". For "pkg.task.Job.start" set boundary.entryModule to "pkg.task". Add init:{"args":["$topo"]} to instantiate Job, omit for static/class methods. Default entry arguments are ($topo,$request). Override with invoke:{"args":["$request"],"kwargs":{"inventory":"$topo"}} or invoke:{} for no inputs. keywords:["inventory","params"] is shorthand for two keyword-only inputs in topo,request order.',
  'For a real transport function use boundary {"module":"pkg.wire","path":"Channel.send","target":["self","node"],"command":["packet","field"],"reply":"text"}. Name its defining module and function or class method. Paths start with actual formal parameters, then field names or array indices. Async detected automatically.',
  'When the caller supplies the final transport, inject it exactly where required. Example for run(topo,send,*,form) calling send(host,cmd=text,stage=phase): boundary {"callback":true,"invoke":{"args":["$topo","$wire"],"kwargs":{"form":"$request"}},"target":["args",0],"command":["kwargs","cmd"],"phase":["kwargs","stage"]}. Omit module/path. Add async:true if $wire is awaited. The terminal name is entry + ".callback". Use ["args",index,...] or ["kwargs","name",...] from the actual callback call. For either mode include phase only if the actual wire supplies "worker" or "cleanup".',
  'init and invoke allow nested lists, dictionaries and only "$topo", "$request", {"$path":["$request","field"]} (or $topo) and callback-only "$wire" as inputs. Use {"$attrs":{"send":"$wire","nodes":"$topo"}} for an attribute context, {"$new":"Context","args":["$topo"],"kwargs":{"send":"$wire"}} for a project class visible in the entry module.',
  'For command tokens use command:{"parts":[["tool"],["tokens"]],"join":" "} with actual paths only, joining by " " or "". reply may be text (default), bytes, tuple (exit_code,stdout,stderr), mapping {stdout,stderr,exit_code}, or an object/tuple array with leaves "$stdout","$bytes","$stderr","$status", e.g. {"body":"$stdout","rc":"$status"}. Each reply can be a string or {stdout:"...",stderr:"...",exit_code:0}. Argv arrays and join:" " or "shell" preserve argument boundaries using shlex.join. join:"" accepts only raw text fragments, never argv.',
  'Optional reference-only fixture for projects with missing dependencies: entry "pkg.task.Job.run", boundary {"entryModule":"pkg.task","adapter":{"globals":{"LOG":"$logger","fw.Base":"$base","lib.Error":"$exception","threading.Thread":"$thread","time":"$clock","_":"$identity"},"instance":{"cache":{},"io":{"$attrs":{"lookup":{"$return":{"$path":["$request","data"]}}}}},"process":{"check":"check_exit_code","error":"lib.Error"},"errors":{"lib.Error":"transport"},"strip":["fw.trace"]},"path":"_execute","target":["$topo","host"],"command":["args"],"reply":["$stdout","$stderr"],"invoke":{"args":["$request"]}}. Terminal is entry without final method + "." + path, e.g. pkg.task.Job._execute. No module/callback. Path names an actual self._execute(*argv,**kwargs), self.driver.send or a module terminal for a module function. command:["args"] preserves argv via shlex.join; ["args",0] for a single list or string. args excludes self. Target from $topo path or actual args/kwargs. process OPTIONAL: raise a mock exception with exit_code,stdout,stderr,cmd on nonzero unless accepted by given kwarg. No process means no exception.',
  'Fixture loads original definitions (no method body changes); ignores external imports/package boot, keeps standard imports and assignments. Supply missing imports via adapter.globals (dotted names accepted; never override source assignments except an application logger factory with $logger), instance attributes via adapter.instance instead of calling __init__ unless init specified. Set strip to names of IRRELEVANT framework decorators to omit. External symbols: $thread deterministic synchronous Thread, $clock sleep stub, $context no-op lock/context, $logger, $identity, $noop, $base (object), $exception. Load original helper as global via {"$source":"pkg.util","member":"helper"} (member optional). Use probes for missing setup. Never mock business behavior, original methods, command generation, parsing, results, or inject commands. All wire calls require real project frames.',
  'Fixture fields and arguments accept JSON literals, $request, $topo, $path arrays, $attrs, external infrastructure mock {"$return":value} or {"$sequence":[value1,value2]} with $args/$kwargs from its invocation. Optional adapter.setup and adapter.teardown are arrays of ORIGINAL methods, e.g. [{"path":"release","args":["$item"],"each":{"$path":["$request","items"]},"when":{"$path":["$item","owned"]}}]. Successful setup precedes entry, teardown runs in finally after entry with cleanup phase. If the entry itself already calls its cleanup method, use adapter.cleanupFrames:["release"] to label nested cleanup traffic; do not invoke twice. Methods accept optional save:"before" exposing $before, when:$success or predicates {"$and":[x,y]},{"$or":[x,y]},{"$not":x},{"$in":[x,list]},{"$eq":[x,y]}; $result available on success. Result must be original entry dict, other JSON results wrapped as {"value":original}. errors maps source exception names to condition/parse/transport/recovery.'
].join('\n')
