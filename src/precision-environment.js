// Expert-only dependency preparation. Nothing here is selected by model output.
// Only the capture child sees its prepared vendor path. Neither OpenCode nor the
// portable Python worker inherits packages or a different system interpreter.
import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { cp, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'

const helper=fileURLToPath(new URL('../tools/precision_environment.py',import.meta.url))
const system=()=>Object.fromEntries(Object.entries(process.env).filter(([key])=>
  /^(PATH|SYSTEMROOT|WINDIR|TEMP|TMP|TMPDIR|LANG|LC_ALL)$/i.test(key)))

async function inspect(input,signal){
  const python=process.env.PANGEA_PYTHON||(process.platform==='win32'?'python':'python3')
  return new Promise((resolve,reject)=>{
    const child=execFile(python,['-I','-B','-S','-X','utf8',helper],{
      signal,timeout:60000,maxBuffer:2*1024*1024,env:system(),windowsHide:true,
    },(error,out,err)=>{
      if(error)return reject(new Error('依赖环境检查失败 '+(err.trim().split('\n').at(-1)||error.code)))
      try{resolve(JSON.parse(out))}catch{reject(new Error('无效的依赖环境记录'))}
    })
    child.stdin.on('error',()=>{})
    child.stdin.end(JSON.stringify(input))
  })
}

async function resolveWheels(home,requirements,signal){
  const uv=process.env.PANGEA_PRECISION_UV||'uv'
  if(uv!=='uv'&&!path.isAbsolute(uv))throw Error('Dependency resolver must be an absolute path')
  const python=process.env.PANGEA_PYTHON||(process.platform==='win32'?'python':'python3')
  const wheelhouse=process.env.PANGEA_PRECISION_WHEELHOUSE
  const vendor=path.join(home,'vendor')
  const input=path.join(home,'input.txt')
  const env={...system(),HOME:home,USERPROFILE:home,TEMP:home,TMP:home,TMPDIR:home,
    XDG_CONFIG_HOME:home,XDG_CACHE_HOME:home,XDG_DATA_HOME:home}
  const args=['pip','install','--no-config','--no-sources','--no-python-downloads','--only-binary',':all:',
    '--cache-dir',path.join(home,'cache'),'--link-mode','copy','--python',python,'--target',vendor,'-r',input]
  if(wheelhouse){
    if(!path.isAbsolute(wheelhouse))throw Error('Wheelhouse must be an absolute path')
    args.push('--offline','--no-index','--find-links',await realpath(wheelhouse))
  }else{
    if(process.env.PANGEA_PRECISION_WHEELS!=='online')throw Error('Offline mode requires a wheelhouse')
    args.push('--default-index','https://pypi.org/simple')
  }
  await writeFile(input,requirements.join('\n')+'\n',{flag:'wx',mode:0o600})
  await new Promise((resolve,reject)=>execFile(uv,args,{env,cwd:home,signal,windowsHide:true,
    timeout:120000,maxBuffer:2*1024*1024},error=>{
    // Never propagate resolver URLs, server responses or local paths to the model.
    if(error)return reject(new Error('wheel resolver '+String(error.code||error.signal||'unavailable')))
    resolve()
  }))
  return vendor
}

export function precisionEnvironment({signal,onProgress,journalPath}){
  let scratch,source,vendor,plan
  const report={schema:1,mode:'stdlib',phase:'pending',imports:[],captures:0}
  const persist=async()=>{
    if(journalPath)await writeFile(journalPath+'.environment.json',JSON.stringify(report,null,2),{mode:0o600})
  }
  async function prepare(snapshot){
    if(source)throw Error('不能跨任务复用依赖环境')
    source=snapshot
    signal?.throwIfAborted()
    report.phase='discover'
    onProgress?.('检查 Python 解释器、工程依赖和离线环境')
    plan=await inspect({root:source.base,scripts:source.prefix},signal)
    const {virtual,requirements,documents,...metadata}=plan
    Object.assign(report,metadata,{declarations:requirements.length,documents:{}})
    for(const name of documents) {
      report.documents[name]=await source.digest(name)
      await source.confirm(name)
    }
    if(virtual){
      scratch=await realpath(await mkdtemp(path.join(tmpdir(),'pv-dependencies-')))
      vendor=path.join(scratch,'vendor')
      await cp(path.join(source.base,virtual),vendor,{recursive:true,force:false,errorOnExist:true})
      report.mode='snapshot'
    }else if(requirements.length){
      if(process.env.PANGEA_PRECISION_WHEELHOUSE||process.env.PANGEA_PRECISION_WHEELS==='online'){
        report.phase='resolve'
        await persist()
        onProgress?.('正在独立临时目录准备 '+requirements.length+' 项声明依赖，仅允许二进制 wheel')
        scratch=await realpath(await mkdtemp(path.join(tmpdir(),'pv-dependencies-')))
        try{
          vendor=await resolveWheels(scratch,requirements,signal)
          report.mode=process.env.PANGEA_PRECISION_WHEELHOUSE?'wheelhouse':'online'
        }catch(error){
          signal?.throwIfAborted()
          // An optional or unused declaration must not prevent an isolated
          // original entry that can run without the extra packages.
          report.unresolved=error.message.startsWith('wheel resolver ')?error.message:'依赖仓库不可用'
        }
      }else report.unresolved='离线模式未配置 wheel 仓库'
    }
    if(vendor)report.inventory=await inspect({vendor},signal)
    report.phase='ready'
    const warning=report.unresolved||report.unsupported?'，部分声明未解析，仍须原工程实跑':''
    onProgress?.('Python '+report.python+' 隔离环境已准备 · '+report.mode+warning)
    await persist()
  }
  async function captured(promise){
    if(!source)return promise
    report.phase='capture'
    let result
    try{result=await promise}catch(error){
      const reason=/(ModuleNotFoundError|ImportError):/.test(error.message)?'import':
        /unexpected external I\/O/.test(error.message)?'externalIO':'original'
      report.rejections??={}
      report.rejections[reason]=(report.rejections[reason]||0)+1
      await persist()
      throw error
    }
    report.captures++
    for(const row of result.samples||[]){
      const events=row.importProbes||[]
      if(events.length&&report.imports.length<20){
        report.imports.push({count:events.length,sample:row.id,events:events.slice(0,8)})
        if(report.imports.length===1)onProgress?.('已拒绝并记录依赖导入期间的本机能力探测')
      }
    }
    await persist()
    return result
  }
  async function finish(){
    if(!source)return
    for(const name of plan.documents)await source.confirm(name)
    if(vendor&&report.inventory.digest!==(await inspect({vendor},signal)).digest)
      throw Error('本次对照使用的依赖环境已发生变化')
    report.phase='complete'
    await persist()
  }
  async function close(){
    try{
      if(source&&report.phase!=='complete'){
        report.failedAt=report.phase
        report.phase=signal?.aborted?'cancelled':'incomplete'
        await persist()
      }
    }finally{
      if(scratch)await rm(scratch,{recursive:true,force:true})
    }
  }
  function args(root){
    if(source&&source.base!==root)throw Error('依赖与工程快照不匹配')
    return vendor?['--dependencies',vendor]:[]
  }
  return {prepare,captured,finish,close,args,report}
}
