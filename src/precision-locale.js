// Only a fixed locale delta can travel over the text transport. The recorded
// program remains a separate token and is still subject to all program checks.
const localeKeys=new Set(['LANG','LC_ALL','LC_CTYPE','LC_MESSAGES'])
const localeValue=/^(?:POSIX|C(?:\.UTF-?8)?|[a-z]{2,3}(?:_[A-Z]{2})?(?:\.UTF-?8)?)$/i
export function localeArguments(env) {
  if(!env||typeof env!=='object'||Array.isArray(env))throw Error('invalid process environment')
  const names=Object.keys(env).sort()
  if(names.some(k=>!localeKeys.has(k)||typeof env[k]!=='string'||!localeValue.test(env[k]))) {
    throw Error('changed environment requires a portable target binding')
  }
  return names.length?['env',...names.map(k=>k+'='+env[k])]:[]
}
