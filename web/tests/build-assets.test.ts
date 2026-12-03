import { execFile } from 'node:child_process'
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

import ts from 'typescript'
import { expect, test } from 'vitest'

const exec = promisify(execFile)
const web = fileURLToPath(new URL('../', import.meta.url))
const urls = /https?:\/\/[^\s"'`<>]*/gi
const namespaceIds = new Set([
  'http://www.w3.org/2000/svg',
  'http://www.w3.org/1998/Math/MathML',
  'http://www.w3.org/1999/xlink',
  'https://schema.org',
])

function externalUrls(source: string, file: string): string[] {
  if (file.endsWith('.js')) {
    const urlsFound: string[] = []
    const ast = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS)
    function visit(node: ts.Node) {
      if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) {
        if (!namespaceIds.has(node.text)) {
          // Vue passes this identifier to error handlers. The runtime never requests it.
          const diagnostic = ts.isTemplateHead(node) && node.text === 'https://vuejs.org/error-reference/#runtime-'
          if (!diagnostic) urlsFound.push(...(node.text.match(urls) ?? []))
        }
      } else if (ts.isRegularExpressionLiteral(node)) {
        urlsFound.push(...(node.getText(ast).match(urls) ?? []))
      }
      ts.forEachChild(node, visit)
    }
    visit(ast)
    return urlsFound
  }
  const content = file.endsWith('.html') ? source.replace(/<!--[\s\S]*?-->/g, '') : source.replace(/\/\*[\s\S]*?\*\//g, '')
  return content.match(urls) ?? []
}

test('the URL scan ignores comments and reports literal external resources', () => {
  expect(externalUrls('/* https://license.example */ fetch("https://cdn.example/app.js")', 'app.js'))
    .toEqual(['https://cdn.example/app.js'])
  expect(externalUrls('/* https://license.example */ @import "https://cdn.example/app.css";', 'app.css'))
    .toEqual(['https://cdn.example/app.css'])
  expect(externalUrls('<!-- https://license.example --><img src="http://cdn.example/logo.png">', 'index.html'))
    .toEqual(['http://cdn.example/logo.png'])
})

test.each(['admin', 'panel', 'landing'])('built %s assets are same-origin and use CSP-safe markup', async (app) => {
  const output = await mkdtemp(join(tmpdir(), `lpanel-${app}-`))
  try {
    await exec(process.execPath, ['node_modules/vite/bin/vite.js', 'build', `src/${app}`, '--config', 'vite.config.ts', '--outDir', output], {
      cwd: web,
      env: { ...process.env, NODE_ENV: 'production' },
    })
    const files = await readdir(output, { recursive: true })
    const assets = files.filter((file) => /\.(?:html|css|js)$/.test(file))
    expect(assets.some((file) => file.endsWith('.js'))).toBe(true)
    for (const file of assets) {
      const source = await readFile(join(output, file), 'utf8')
      expect(externalUrls(source, file), file).toEqual([])
      if (file.endsWith('.html')) {
        expect(source).not.toMatch(/<style\b|\sstyle\s*=|<script\b(?![^>]*\bsrc\s*=)/i)
      }
    }
    const html = await readFile(join(output, 'index.html'), 'utf8')
    expect(html).toMatch(/<script src="\/theme-init\.js"><\/script>[\s\S]*<script type="module"/)
    expect(files).toContain('theme-init.js')
    expect(files.some((file) => file.endsWith('.woff2'))).toBe(true)
    expect(files).toEqual(expect.arrayContaining(['licenses/Inter.txt', 'licenses/Lucide.txt']))
    if (app === 'landing') expect(html).toMatch(/<!-- landing metadata -->[\s\S]*<!-- \/landing metadata -->/)
  } finally {
    await rm(output, { recursive: true, force: true })
  }
}, 30_000)
