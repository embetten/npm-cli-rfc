const { readdirSync, readFileSync } = require('node:fs')
const { join, relative, resolve } = require('node:path')

const source = resolve(__dirname, '..', '..', 'npm-registry-fetch', 'lib')
const bundled = resolve(__dirname, '..', 'node_modules', 'npm-registry-fetch', 'lib')

const listFiles = root => new Set(readdirSync(root, { recursive: true, withFileTypes: true })
  .filter(entry => entry.isFile())
  .map(entry => relative(root, join(entry.parentPath, entry.name))))
const readSource = file => readFileSync(file, 'utf8').replace(/\r\n/g, '\n')

const sourceFiles = listFiles(source)
const bundledFiles = listFiles(bundled)
const drift = [...new Set([...sourceFiles, ...bundledFiles])].sort().filter(file =>
  !sourceFiles.has(file) || !bundledFiles.has(file) ||
  readSource(join(source, file)) !== readSource(join(bundled, file)))

if (drift.length) {
  process.stderr.write(`Bundled npm-registry-fetch lib/ differs from the sibling checkout:\n${drift.join('\n')}\n`)
  process.exitCode = 1
} else {
  process.stdout.write('Bundled npm-registry-fetch lib/ matches the sibling checkout.\n')
}
