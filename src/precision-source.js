// The expert chooses a trusted root. Materialize private bytes without following
// links, applying filename patterns, executing the project or interpreting text.
import {createHash} from 'node:crypto'
import {constants,createReadStream} from 'node:fs'
import {chmod,copyFile,lstat,mkdir,open,readdir,realpath} from 'node:fs/promises'
import path from 'node:path'

const slash=s=>s.split(path.sep).join('/')
function inside(root,file){
  const rel=path.relative(root,file)
  return !path.isAbsolute(rel)&&rel.split(path.sep)[0]!=='..'
}
function check(value,why){if(!value)throw Error(why)}
export async function digestFile(file,signal){
  const sum=createHash('sha256')
  for await(const chunk of createReadStream(file,{signal}))sum.update(chunk)
  return sum.digest('hex')
}

export async function snapshot(project,scripts,dir,signal){
  const root=await realpath(project)
  const scope=path.resolve(root,scripts)
  check(!path.isAbsolute(scripts)&&inside(root,scope)&&await realpath(scope)===scope&&
    (await lstat(scope)).isDirectory(),'用例目录必须在选定工程内')
  const rel=slash(path.relative(root,scope))
  const prefix=rel?rel+'/':''
  const base=path.join(dir,'source')
  const files=new Map(),ignored=[]
  async function walk(folder){
    const out=path.join(base,path.relative(root,folder))
    await mkdir(out,{recursive:true,mode:0o700})
    for(const f of await readdir(folder,{withFileTypes:true})){
      signal?.throwIfAborted()
      const name=path.join(folder,f.name)
      const key=slash(path.relative(root,name))
      if(name===dir||['.git','.svn','.hg'].includes(f.name))continue
      if(f.isSymbolicLink()||!(f.isFile()||f.isDirectory())){ignored.push(key);continue}
      check(await realpath(name)===name,'工程路径已变化 '+key)
      if(f.isDirectory()){await walk(name);continue}
      const dest=path.join(out,f.name)
      await copyFile(name,dest,constants.COPYFILE_EXCL|constants.COPYFILE_FICLONE)
      await chmod(dest,0o400)
      files.set(key,(await lstat(dest)).size)
    }
  }
  await walk(root)
  check([...files.keys()].some(k=>k.startsWith(prefix)),'选定目录没有可读取的普通文件')
  const hashes=new Map()
  const locate=async k=>{
    check(files.has(k),'文件不在本次工程快照内')
    const full=path.join(base,k)
    check(await realpath(full)===full&&(await lstat(full)).isFile(),'工程快照文件已变化')
    return full
  }
  return {files,prefix,base,ignored,
    async digest(k){
      if(!hashes.has(k))hashes.set(k,await digestFile(await locate(k),signal))
      return hashes.get(k)
    },
    async confirm(k){
      const original=path.join(root,k)
      check(files.has(k)&&await realpath(original)===original&&
        await digestFile(original,signal)===await this.digest(k),'Source changed: '+k)
    },
    async chunk({file,offset=0,length=4096,encoding='base64'}){
      check(typeof file==='string'&&Number.isSafeInteger(offset)&&offset>=0&&
        Number.isSafeInteger(length)&&length>0&&length<=16384&&['utf8','hex','base64'].includes(encoding),'Invalid resource offset, length or encoding')
      const handle=await open(await locate(file),'r')
      try{
        const bytes=Buffer.alloc(length)
        const {bytesRead}=await handle.read(bytes,0,length,offset)
        return {file,size:files.get(file),offset,bytesRead,encoding,data:bytes.subarray(0,bytesRead).toString(encoding)}
      }finally{await handle.close()}
    },
  }
}

