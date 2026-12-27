// The worker cannot issue observations. Host-side probes have separate evidence.
// Only the parameterised wire and state contract travel with the operation.
import {argvCommand, inspectArgv, isSafeTool, renderArgv, stripLocale} from './precision-argv.js'

function need(ok,message){
  if(!ok)throw Object.assign(new Error('Observer: '+message),{outcome:'policy'})
}
function record(x){return x&&typeof x==='object'&&!Array.isArray(x)}
function list(x){return [x,...(x.prepare||[]),...(x.watch||[])]}
const validRaw=s=>typeof s==='string'&&s.length<=8192&&!s.includes('\0')
export function inspectObserver(s,{slot,slots,fixedTool,badOption},scope){
  const ob=s.observer
  need(record(ob)&&s.effect==='change'&&s.undo&&s.state&&
    !['claim','baseline','ownedBy','skipOnExit'].some(k=>Object.hasOwn(s,k))&&!s.undo.skipOnExit,
    'attach only to a paired change, without an in-flow baseline or exit exemptions')
  need(!Object.hasOwn(ob,'watch')||Array.isArray(ob.watch)&&ob.watch.length<=8,'invalid protection list')
  need(!Object.hasOwn(ob,'prepare')||Array.isArray(ob.prepare)&&ob.prepare.length>0&&ob.prepare.length<=6,
    'expected up to six ordered precursor reads')
  need((ob.prepare?.length??0)+(ob.watch?.length??0)+(s.state.watch?.length??0)<=12,'too many combined read operations')
  need(scope.keys.length>0,'a dynamic resource identity must occur in the operation and its recovery')
  for(const [i,q] of list(ob).entries()){
    const precursor=i>0&&i<=ob.prepare?.length
    need(record(q)&&Object.keys(q).every(k=>['command','before','argv'].includes(k)||(!i&&['watch','prepare'].includes(k))||
      (precursor&&k==='after')),'the portable contract contains unverified observer data')
    need(typeof q.command==='string'&&q.command.length<=1536&&q.command===q.command.trim()&&
      validRaw(q.before)&&(!Object.hasOwn(q,'after')||validRaw(q.after)),
      'expected command and complete successful pre-state text')
    const text=q.command.replace(slot,'#')
    if(Object.hasOwn(q,'argv'))inspectArgv(q,{slot,slots,fixedTool,badOption})
    const [tool,...args]=stripLocale(q.argv?q.argv.map(a=>a.replace(slot,'#')):text.split(' '))
    need(!q.command.replace(slot,'').includes('#')&&/^[A-Za-z0-9#_. :,=+@%/-]+$/.test(text)&&
      fixedTool(tool)&&isSafeTool(tool)&&args.length>0&&
      args.every(x=>x&&!badOption(x.split('=')[0])&&!/^-[^=]*#/.test(x)&&!/(^|[=/])\.\.(\/|$)/.test(x))&&
      q.command!==s.command&&q.command!==s.undo.command,'expected a separate bounded read operation')
    const keys=slots(q.command)
    need((i||scope.keys.every(k=>keys.includes(k)))&&
      [...keys,...slots(q.before),...slots(q.after??'')].every(k=>scope.keys.includes(k)),
      'observation must bind the same resource keys as write and undo')
  }
  need(new Set(list(ob).map(o=>o.command)).size===list(ob).length,'duplicate probe')
}

export function observerSample(s,render){
  const observations=list(s.observer).map((q,i)=>{
    const precursor=i>0&&i<=s.observer.prepare?.length
    const argv=q.argv?.map(a=>render(a))
    const command=argv?renderArgv(q,render):render(q.command),stdout=render(q.before)
    const expectAfter=q.after===undefined?undefined:render(q.after)
    need((argv?command.length<=2048:/^[A-Za-z][\w. :,=+@%/-]{0,2047}$/.test(command))&&
      !/(^|[=/])\.\.(\/|$)/.test(command)&&validRaw(stdout)&&
      (expectAfter===undefined||validRaw(expectAfter)),'unsafe rendered probe')
    return {command,stdout,code:0,reply:{exit_code:0,stdout,stderr:''},used:new Set(),
      ...(argv?{argv}:{}),...(precursor?{prepare:true,...(expectAfter===undefined?{}:{expectAfter})}:{})}
  })
  const [primary,...watch]=observations
  primary.watch=watch
  return primary
}

// A signed, host-rendered argv must reproduce the entire wire verbatim.
// Never accept quoted text on a legacy raw command channel.
export function checkBoundRead(command,argv){
  argvCommand(argv)
  const [tool,...args]=stripLocale(argv)
  need(isSafeTool(tool)&&args.length>0&&
    renderArgv({argv},x=>x)===command,'invalid observation argv')
}

export async function observerEvidence(source,tools,descriptor,{process=false}={}){
  const {file,excerpt,reason}=descriptor||{}
  const command=descriptor?.argv?argvCommand(descriptor.argv):descriptor?.command
  need(source?.files?.has(file)&&tools?.some(t=>t.tool==='read'&&t.status==='completed'&&t.file===file),
    'read the original query implementation, not just its callers')
  need(typeof excerpt==='string'&&excerpt.trim().length>=7&&excerpt.length<=1600&&
    typeof reason==='string'&&reason.trim().length>=12&&reason.length<=1400&&typeof command==='string',
    'supply a short verbatim observation excerpt and reason')
  const [tool,verb]=stripLocale(command.split(' '))
  const tokens=excerpt.split(/[^a-zA-Z0-9_.-]+/)
  // A process-level capture witnesses the final argv even when the tool
  // and its switches originate in different modules. Keep the verbatim
  // source check and require that file among the executed dependencies.
  need(process||tokens.includes(tool)&&(!verb||!/^[a-zA-Z][\w.-]*$/.test(verb)||tokens.includes(verb)),
    'cite the original fixed query tokens')
  await source.confirm(file)
  let tail=Buffer.alloc(0),found=false
  for(let offset=0;offset<source.files.get(file);){
    const {data,bytesRead}=await source.chunk({file,offset,length:16384,encoding:'base64'})
    need(bytesRead>0,'incomplete source read')
    const bytes=Buffer.concat([tail,Buffer.from(data,'base64')])
    if(bytes.includes(Buffer.from(excerpt))){found=true;break}
    tail=bytes.subarray(-Buffer.byteLength(excerpt))
    offset+=bytesRead
  }
  need(found,'query evidence not found verbatim in original')
}
