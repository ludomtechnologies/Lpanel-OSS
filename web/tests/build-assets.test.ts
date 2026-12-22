import { execFile } from 'node:child_process'
import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { gzipSync } from 'node:zlib'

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
const technicalPanelNames = [
  /\/etc\/lpanel\/lpanel\.conf\b/g,
  /\/var\/lib\/lpanel\/cpanel-inbox\b/g,
  /\blpanel-api\b/g,
  /\.lpanel-(?:deploy\.json|ftp\/)/g,
  /\blpanel\.(?:theme|table-density|nginx-restart-job|service-operations|(?:terminal-jobs|sidebar|navigation)\.)/g,
  /\blpanel:(?:admin|client)-setup:/g,
  /\blpanel-terminal-v1\b/g,
  /\bX-Lpanel-Signature\b/g,
  /("code",null,)"lpanel"(?=(?:,-1)?\))/g, // Git's literal username in a code element.
  /<code>lpanel<\/code>/g,
]
const brandAssets = [
  'brand/wordmark-light.webp', 'brand/wordmark-light@2x.webp',
  'brand/wordmark-dark.webp', 'brand/wordmark-dark@2x.webp',
  'favicon.ico', 'favicon-16.png', 'favicon-32.png', 'apple-touch-icon.png',
  'icon-192.png', 'icon-512.png', 'icon-maskable-512.png', 'site.webmanifest',
]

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
      timeout: 90_000,
    })
    const files = await readdir(output, { recursive: true })
    const assets = files.filter((file) => /\.(?:html|css|js)$/.test(file))
    expect(assets.some((file) => file.endsWith('.js'))).toBe(true)
    const html = await readFile(join(output, 'index.html'), 'utf8')
    for (const locale of ['en-GB', 'fil', 'es']) {
      const chunk = assets.find(file => new RegExp(`^assets/${locale}-.*\\.js$`).test(file))
      expect(chunk, locale).toBeDefined()
      expect(html).not.toContain(chunk)
    }
    let hasBundledBrand = false
    for (const file of assets) {
      const source = await readFile(join(output, file), 'utf8')
      expect(externalUrls(source, file), file).toEqual([])
      if (file.endsWith('.js')) {
        expect(source, file).not.toMatch(/\b(?:eval\s*\(|new\s+Function\s*\()/)
      }
      const visible = technicalPanelNames.reduce((content, allowed) => content.replace(allowed, ''), source)
      expect(visible.match(/\blpanel\b/gi), file).toBeNull()
      if (file.endsWith('.js') && source.includes('LUDOM PANEL')) hasBundledBrand = true
      if (file.endsWith('.html')) {
        expect(source).not.toMatch(/<style\b|\sstyle\s*=|<script\b(?![^>]*\bsrc\s*=)/i)
      }
    }
    expect(html).toMatch(/<title>[^<]*LUDOM PANEL[^<]*<\/title>/)
    expect(hasBundledBrand).toBe(true)
    expect(files).toEqual(expect.arrayContaining(brandAssets))
    for (const file of brandAssets.filter((asset) => /^(?:favicon|apple-touch|site\.)/.test(asset))) {
      expect(html).toContain(`href="/${file}"`)
    }
    const manifest = JSON.parse(await readFile(join(output, 'site.webmanifest'), 'utf8'))
    expect(manifest.name).toBe('LUDOM PANEL')
    const bytes = await Promise.all(brandAssets.map(async (file) => gzipSync(await readFile(join(output, file))).length))
    expect(bytes.reduce((total, size) => total + size, 0)).toBeLessThan(60_000)
    expect(html).toMatch(/<script src="\/theme-init\.js"><\/script>[\s\S]*<script type="module"/)
    expect(files).toContain('theme-init.js')
    expect(files.some((file) => file.endsWith('.woff2'))).toBe(true)
    expect(files).toEqual(expect.arrayContaining(['licenses/Inter.txt', 'licenses/Lucide.txt']))
    expect(html).not.toContain('%i18n:')
    if (app === 'admin') expect(html).toContain('<title>LUDOM PANEL · Administration</title>')
    if (app === 'landing') {
      expect(html).toMatch(/<!-- landing metadata -->[\s\S]*<!-- \/landing metadata -->/)
      expect(html).toContain('<title>A better home for your website | LUDOM PANEL</title>')
    }
  } finally {
    await rm(output, { recursive: true, force: true })
  }
}, 120_000)
