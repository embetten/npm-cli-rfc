const { redact } = require('@npmcli/redact')

const protectedKeys = [
  'auth',
  'authToken',
  'certfile',
  'email',
  'keyfile',
  'password',
  'username',
]

const isProtected = k => {
  if (k.startsWith('_') || protectedKeys.includes(k)) {
    return true
  }
  if (k.startsWith('//')) {
    return k.includes(':_') ||
      protectedKeys.some(p => k.endsWith(`:${p}`) || k.endsWith(`:_${p}`))
  }
  return false
}

const isPrivate = (k, v) => isProtected(k) || redact(v) !== v

module.exports = { isProtected, isPrivate }
