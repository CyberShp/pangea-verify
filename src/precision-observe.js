// The worker requests a typed observation. Only the host constructs a
// shell expression, and only for metadata in the target kernel/device tree.
// The capture side renders the actual source arguments independently.
import { renderArgv } from './precision-argv.js'

const commands = new Map([
  ['read', 'cat -- '],
  ['list', 'ls -1A -- '],
  ['glob', 'ls -d1 -- '],
  ['exists', 'test -e '],
  ['islink', 'test -L '],
  ['readlink', 'readlink -- '],
  ['realpath', 'readlink -e -- '],
])
const kernel = /^\/sys\/(?:block|class|devices|bus)\//
const devices = /^\/dev\/(?:(?:disk|mapper)\/.+|[a-zA-Z0-9_.@+-]+)$/
const sensitive = /(?:password|passwd|secret|token|private|keyring|credential|auth|chap|shadow)|^(?:config|mem|kmem|port|eeprom|rom|nvram|fd|stdin|stdout|stderr|resource(?:[0-9]+(?:_wc)?)?)$/i
function requireValue(ok, why) {
  if (!ok) throw Object.assign(new Error(why), {outcome:'policy'})
}
function observation(kind, path) {
  requireValue(commands.has(kind) && typeof path==='string' && path.length<=768 &&
    (kernel.test(path) || kind!=='read' && devices.test(path)), 'Observation is outside the target metadata roots')
  const parts=path.slice(1).split('/')
  requireValue(parts.length<=32 && parts.every(k=>/^[A-Za-z0-9_:+@,=*-][A-Za-z0-9_.:+@,=*-]{0,159}$/.test(k) &&
      !sensitive.test(k) && !k.includes('**')), 'Unsafe metadata path')
  const stars=path.split('*').length-1
  requireValue(kind==='glob'?stars>0 && stars<=8:stars===0,'Wildcard requires bounded glob observation')
  return commands.get(kind)+path
}
export function safeObservationWire(command) {
  if (typeof command!=='string') return false
  for (const [kind,prefix] of commands) {
    if (!command.startsWith(prefix)) continue
    try { return observation(kind,command.slice(prefix.length))===command }
    catch { return false }
  }
  return false
}
export function ioRule(action, {slot, slots}) {
  if (!Object.hasOwn(action,'observe')) return null
  requireValue(action.effect==='query' && !Object.hasOwn(action,'stdin') && typeof action.command==='string',
    'Observation must be an explicit query with no standard input')
  observation(action.observe,action.command.replace(slot,'v'))
  return {tool:'file',args:[...new Set(slots(action.command))]}
}
// Input is data only. No newlines, quotes, shell grammar, or dynamic format.
// Match shlex.quote for this bounded alphabet, including the empty string.
function stdinPrefix(data) {
  requireValue(typeof data==='string' && data.length<=1024 && /^[a-zA-Z0-9_. :,=+@%/-]*$/.test(data),
    'Invalid bounded text standard input')
  return 'printf %s '+(data && !data.includes(' ')?data:"'"+data+"'")+' | '
}
export function stdinArgs(action, {slot,slots}) {
  if (!Object.hasOwn(action,'stdin')) return []
  requireValue(!Object.hasOwn(action,'observe') && typeof action.stdin==='string','Invalid standard input template')
  stdinPrefix(action.stdin.replace(slot,'v'))
  return [...new Set(slots(action.stdin))]
}
export function renderWire(action, render, recordOnly=false) {
  const text=Object.hasOwn(action,'argv')?renderArgv(action,render,recordOnly):render(action.command)
  if (Object.hasOwn(action,'observe')) {
    requireValue(action.effect==='query' && !Object.hasOwn(action,'stdin'),'Only read observations are allowed')
    // A dynamic component cannot change the depth or introduce a new glob.
    // Quoted input selectors may themselves contain slashes or asterisks.
    const template=action.command.replace(/"(?:[^"\\]|\\.)*"/g,'')
    for(const ch of ['/', '*'])requireValue(text.split(ch).length===template.split(ch).length,
      'Metadata arguments must be single path components')
    return observation(action.observe,text)
  }
  if (!Object.hasOwn(action,'stdin')) return text
  requireValue(typeof text==='string' && /^[a-zA-Z][a-zA-Z0-9_. :,=+@%/-]*$/.test(text),
    'Invalid command accepting standard input')
  const line=stdinPrefix(render(action.stdin))+text
  requireValue(line.length<=2048,'Command and standard input exceed the wire limit')
  return line
}
