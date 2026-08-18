const t = require('tap')
const { readFileSync } = require('node:fs')
const { relative, resolve } = require('node:path')
const { globSync } = require('glob')

const root = resolve(__dirname, '../../..')
const expected = [
  'lib/commands/doctor.js',
  'lib/utils/oidc.js',
]

t.test('direct make-fetch-happen imports are reviewed exceptions', t => {
  const imports = globSync(['lib/**/*.js', 'workspaces/*/lib/**/*.js'], {
    cwd: root,
    absolute: true,
  }).filter(file => /require\(['"]make-fetch-happen['"]\)/.test(readFileSync(file, 'utf8')))
    .map(file => relative(root, file).replaceAll('\\', '/'))
    .sort()

  t.same(imports, expected)
  t.end()
})
