import { parse as parseCss } from 'postcss'

// User-facing copy is translated at the point where the UI consumes it.
const textAttributes = /^(?:aria-label|aria-description|aria-valuetext|title|alt|placeholder|data-label|label|description|help|legend|message|notice|text|empty(?:-title|-message|-description|-text|-label)?|loading(?:-text|-label)?|heading|error|detail|hint|caption|summary|eyebrow|confirm-label|cancel-label|copy-label|action-label|identifier-label|search-label|busy-label|fallback|subtitle|reason|input-label|retry-label|success-message|page-label)$/
const textProperties = /^(?:label|title|description|help|message|hint|caption|summary|emptyTitle|emptyText|placeholder|actionLabel|cancelLabel|text|detail|rule|failure|subtitle|columns)$/
const technical = new Set([
  'LUDOM PANEL', 'LPanel', 'WordPress', 'Laravel', 'Joomla', 'Git', 'GitHub', 'Express', 'Next.js', 'Nuxt',
  'Python', 'Node.js', 'npm', 'pnpm', 'yarn', 'Redis', 'Composer', 'Roundcube', 'ModSecurity', 'OWASP CRS',
  'SSH', 'FTP', 'SFTP', 'FTPS', 'WebDAV', 'SSL', 'TLS', 'HTTP', 'HTTPS', 'TCP', 'UDP', 'IPv4', 'IPv6',
  'PHP', 'PHP-FPM', 'phpMyAdmin', 'MariaDB', 'MySQL', 'PostgreSQL', 'SQLite', 'Stripe', 'PayPal',
  'IMAP', 'POP3', 'SMTP', 'STARTTLS', 'SSL/TLS', 'ACME', 'DNS', 'DNSSEC', 'DNSKEY', 'DKIM', 'SPF',
  'DMARC', 'TLSA', 'MX', 'PTR', 'CNAME', 'CAA', 'TXT', 'AAAA', 'SRV', 'NS', 'SOA', 'DS', 'S3', 'A',
  'CSRF', 'CPU', 'RAM', 'URL', 'IP', 'TTL', 'SHA-256', 'PID', 'UID', 'GID', 'MiB', 'GiB', 'KiB', 'TiB',
  'MB', 'GB', 'B', 'kB', 'KB', 'MB/s', 'MiB/s', 'ms', 's', 'min', 'h', 'UTC', 'RSA', 'Ed25519',
  'Let’s Encrypt', "Let's Encrypt", '⌘K',
])
const examples = new Set([
  '/app', 'my-app', 'blog', 'my-project', 'example.com', 'mybusiness.com', 'major.minor.patch',
  'apps/', 'jobs/task.php', 'bin/backup', '.lpanel-ftp/', 'tar.gz', '/example/', 'ns1.example.com',
  '{"APP_MODE": "production"}', 'npm run build', 'staging', 'dig +trace your-zone.example NS', 'php',
  'X-CSRF-Token', 'X-Lpanel-Signature', 'Cache-Control: public', 's-maxage', 'X-Accel-Expires',
  'wp-content/mu-plugins/', 'Authorization: Bearer <key>', 'www', '.lpanel-deploy.json',
  '{ "publish": "public" }', 'public', 'lpanel', 'LPANEL_GIT_CSRF_HEADER', 'X-CSRF-Token: <token>',
  'git --config-env=http.extraHeader=LPANEL_GIT_CSRF_HEADER push',
  'ssh -p', 'sha256=', 'app.example.com', 'cpmove-example.tar.gz',
  '["main.py"]', '[".output/server/index.mjs"]', '["server.js"]',
  'python3 main.py', 'npm run start', 'node .output/server/index.mjs', 'node server.js',
  '{"name":"LUDOM PANEL backups","mimeType":"application/vnd.google-apps.folder"}',
])
const technicalActions = new Set([
  'activate', 'auto_updates', 'backup', 'chmod', 'compress', 'copy', 'core_auto_updates', 'create',
  'deactivate', 'delete', 'disable', 'disable_native_updates', 'enable', 'enable_source', 'extract', 'file',
  'folder', 'image_install', 'install', 'move', 'network_install', 'node_install', 'node_remove',
  'object_cache_disable', 'object_cache_enable', 'object_cache_flush', 'prepare', 'redis_install',
  'remove', 'rename', 'set_default', 'start', 'stop', 'update', 'update_core', 'upload', 'write_text',
])
const copyArguments = new Map([
  ['useResource', [1]], ['useSettingsResource', [1]], ['apiErrorMessage', [1]],
  ['run', [1]], ['confirm', [0]], ['useManagedTerminalJob', [1]], ['track', [1]],
])
const keyName = node => node?.name ?? node?.value
const isTechnical = value => technical.has(value) || examples.has(value) || /^[\d\s:.,/+-]+$/.test(value)
const hasCopy = value => /\p{L}/u.test(value) && !isTechnical(value)
const htmlMessage = /%i18n:\w+%/g
const technicalMetadata = new Set([
  'viewport', 'theme-color', 'color-scheme', 'robots', 'referrer', 'content-type', 'content-security-policy',
  'og:type', 'og:url', 'og:image', 'og:image:url', 'og:image:secure_url', 'og:image:type',
  'og:image:width', 'og:image:height', 'og:locale', 'og:locale:alternate',
  'twitter:card', 'twitter:site', 'twitter:site:id', 'twitter:creator', 'twitter:creator:id', 'twitter:image',
])
const buttonInputTypes = new Set(['submit', 'reset', 'button'])

function staticAttribute(element, name) {
  return element.startTag.attributes.find(attribute => !attribute.directive && attribute.key.name === name)
    ?.value?.value
}

function isTextAttribute(element, name) {
  if (textAttributes.test(name) || (name === 'action' && element.rawName === 'ConfirmDialog')) return true
  if (name === 'value' && element.name === 'input') {
    const type = staticAttribute(element, 'type')?.toLowerCase()
    return buttonInputTypes.has(type) || element.startTag.attributes.some(attribute =>
      attribute.directive && attribute.key.name.name === 'bind'
      && (attribute.key.argument?.type !== 'VIdentifier' || attribute.key.argument.name === 'type'),
    )
  }
  if (name !== 'content' || element.name !== 'meta') return false
  const metadata = ['name', 'property', 'itemprop', 'http-equiv']
    .map(attribute => staticAttribute(element, attribute)?.trim().toLowerCase()).filter(Boolean)
  return metadata.length === 0 || metadata.some(value => !technicalMetadata.has(value))
}

function withoutHtmlMessages(value) {
  if (!value.includes('%i18n:')) return value
  return value.replace(htmlMessage, '').replace(/^[^\p{L}\d]+|[^\p{L}\d]+$/gu, '')
}

function outputStrings(node, visit, resolve, path = [], seen = new Set()) {
  if (!node || seen.has(node)) return
  const next = new Set(seen).add(node)
  const output = (value, selection = path) => outputStrings(value, visit, resolve, selection, next)
  if (!path.length && (node.type === 'Literal' || node.type === 'TemplateLiteral')) visit(node)
  if (node.type === 'TemplateLiteral') node.expressions.forEach(value => output(value))
  if (node.type === 'Identifier') resolve(node).forEach(value => output(value))
  if (['TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'ChainExpression'].includes(node.type)) output(node.expression)
  if (node.type === 'MemberExpression') {
    const key = node.computed ? node.property.type === 'Literal' && node.property.value : node.property.name
    if (typeof key === 'string' || typeof key === 'number') output(node.object, [String(key), ...path])
  }
  if (node.type === 'ObjectExpression' && path.length) {
    const [key, ...remaining] = path
    for (const property of node.properties) {
      if (property.type === 'SpreadElement') output(property.argument)
      else if ((!property.computed || property.key.type === 'Literal') && String(keyName(property.key)) === key) {
        output(property.value, remaining)
      }
    }
  }
  if (node.type === 'ArrowFunctionExpression' && node.expression) output(node.body)
  if (node.type === 'ConditionalExpression') {
    output(node.consequent)
    output(node.alternate)
  }
  if (node.type === 'LogicalExpression') {
    if (node.operator !== '&&') output(node.left)
    output(node.right)
  }
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    output(node.left)
    output(node.right)
  }
  if (node.type === 'ArrayExpression') {
    if (!path.length) node.elements.forEach(value => output(value))
    else if (/^\d+$/.test(path[0])) output(node.elements[Number(path[0])], path.slice(1))
  }
  if (node.type === 'CallExpression') {
    const name = node.callee.name
    if (['ref', 'shallowRef', 'computed'].includes(name)) {
      output(node.arguments[0], path[0] === 'value' ? path.slice(1) : path)
    }
    if (['reactive', 'shallowReactive'].includes(name)) output(node.arguments[0])
  }
}

const cssStrings = /"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'/g
const cssKeywords = /^(?:normal|none|auto|initial|inherit|unset|revert(?:-layer)?|(?:no-)?(?:open|close)-quote)$/i

function decodeCss(value) {
  return value.replace(/\\(?:([\da-f]{1,6})(?:\r\n|[\t\n\f\r ])?|(\r\n|[\n\r\f])|(.))/gi, (_escape, hex, newline, character) => {
    if (hex) {
      const codePoint = Number.parseInt(hex, 16)
      return codePoint > 0 && codePoint <= 0x10ffff ? String.fromCodePoint(codePoint) : '\ufffd'
    }
    return newline ? '' : character
  })
}

function cssCopy(source) {
  let root
  try {
    root = parseCss(source)
  } catch (error) {
    if (error.name !== 'CssSyntaxError') throw error
    return [{ line: error.line, column: error.column, message: `Cannot check CSS for user-facing text. ${error.reason}.` }]
  }
  const messages = []
  root.walkDecls(declaration => {
    if (!['content', 'quotes'].includes(decodeCss(declaration.prop).toLowerCase())) return
    let literalCopy = false
    const remaining = decodeCss(declaration.value.replace(cssStrings, literal => {
      literalCopy ||= hasCopy(decodeCss(literal.slice(1, -1)).trim())
      return ''
    })).replace(/attr\(\s*([\w-]+)\s*\)/gi, (expression, attribute) =>
      textAttributes.test(attribute.toLowerCase()) ? '' : expression,
    ).replace('/', '').trim()
    // Indirect CSS values can also generate copy. Require a checked attribute for dynamic text.
    if (literalCopy || (remaining && !remaining.split(/\s+/).every(token => cssKeywords.test(token)))) {
      messages.push({ ...declaration.source.start, message: `Move user-facing CSS text to the locale catalog. Found ${declaration.value}.` })
    }
  })
  return messages
}

const noHardcodedCopy = {
  meta: {
    type: 'problem',
    schema: [],
    messages: {
      translate: 'Move user-facing text to the locale catalog. Found {{text}}.',
      css: '{{message}}',
    },
  },
  create(context) {
    const reported = new WeakSet()
    const isHtml = context.physicalFilename.endsWith('.html')
    const source = context.sourceCode
    let topScope

    function check(node, value) {
      const text = value?.trim()
      if (text && hasCopy(text) && !reported.has(node)) {
        reported.add(node)
        context.report({ node, messageId: 'translate', data: { text: JSON.stringify(text) } })
      }
    }

    function checkLiteral(node) {
      if (node.type === 'Literal' && typeof node.value === 'string') check(node, node.value)
      if (node.type === 'TemplateLiteral') check(node, node.quasis.map(part => part.value.cooked).join(' '))
    }

    function resolve(node) {
      let scope = source.getScope(node)
      for (let parent = node.parent; parent; parent = parent.parent) {
        if (parent.type !== 'VExpressionContainer') continue
        if (parent.references.find(reference => reference.id === node)?.variable) return []
        scope = topScope
        break
      }
      while (scope && !scope.set.has(node.name)) scope = scope.upper
      return scope?.set.get(node.name).references.map(reference => reference.writeExpr).filter(Boolean) ?? []
    }

    function checkOutput(node, visit = checkLiteral) {
      outputStrings(node, visit, resolve)
    }

    function checkCss(value, start) {
      for (const { line, column, message } of cssCopy(value)) {
        context.report({
          loc: { line: start.line + line - 1, column: column - 1 + (line === 1 ? start.column : 0) },
          messageId: 'css', data: { message },
        })
      }
    }

    function checkSettings(node) {
      const entries = node?.type === 'TSAsExpression' ? node.expression : node
      if (entries?.type !== 'ArrayExpression') return
      for (const entry of entries.elements) {
        if (entry?.type === 'ArrayExpression') checkOutput(entry.elements[0])
      }
    }

    const script = {
      Program(node) {
        topScope = source.scopeManager.acquire(node, true)
        for (const element of source.parserServices.getDocumentFragment?.().children ?? []) {
          if (element.type === 'VElement' && element.name === 'style') {
            for (const child of element.children) checkCss(child.value, child.loc.start)
          }
        }
      },
      Property(node) {
        const key = keyName(node.key)
        if (textProperties.test(key)) checkOutput(node.value)
        if (key === 'settings') checkSettings(node.value)
        if (key === 'action') {
          const confirmation = node.parent.properties.some(property => keyName(property.key) === 'run')
          checkOutput(node.value, literal => {
            if (confirmation || !technicalActions.has(literal.value)) checkLiteral(literal)
          })
        }
      },
      CallExpression(node) {
        const name = keyName(node.callee.property ?? node.callee)
        const positions = node.callee.object?.name === 'toast' && name === 'show' ? [0] : copyArguments.get(name)
        for (const position of positions ?? []) checkOutput(node.arguments[position])
      },
      ReturnStatement(node) {
        const property = node.parent.parent?.parent
        if (property?.type !== 'Property' || property.kind !== 'get') return
        const key = keyName(property.key)
        if (key === 'settings') checkSettings(node.argument)
        if (textProperties.test(key)) checkOutput(node.argument)
      },
      TemplateLiteral(node) {
        const text = node.quasis.map(part => part.value.cooked).join(' ').trim()
        if (/^[A-Z]?[a-z]+ .*[.!?…]$/.test(text)) checkLiteral(node)
      },
      Literal(node) {
        if (typeof node.value === 'string' && /^[A-Z][a-z]+ .*[^\s][.!?…]$/.test(node.value)) {
          checkLiteral(node)
        }
      },
    }

    return source.parserServices.defineTemplateBodyVisitor?.({
      Property: script.Property,
      CallExpression: script.CallExpression,
      VText(node) {
        if (node.parent.name === 'style') {
          checkCss(node.value, node.loc.start)
          return
        }
        check(node, isHtml ? withoutHtmlMessages(node.value) : node.value)
      },
      VAttribute(node) {
        if (node.directive || !node.value) return
        if (isTextAttribute(node.parent.parent, node.key.name)) {
          check(node.value, isHtml ? withoutHtmlMessages(node.value.value) : node.value.value)
        }
        if (node.key.name === 'style') {
          const start = source.getLocFromIndex(node.value.range[0] + 1)
          checkCss(node.value.value, start)
        }
      },
      VExpressionContainer(node) {
        const key = node.parent.key
        if (node.parent.type === 'VElement' || ['text', 'html'].includes(key?.name.name)
          || (key?.name.name === 'bind' && key.argument?.type === 'VIdentifier'
            && isTextAttribute(node.parent.parent.parent, key.argument.name))) {
          checkOutput(node.expression)
        }
      },
    }, script) ?? script
  },
}

const html = {
  preprocess(source) {
    return [{
      text: '<template>\n' + source.replace(/<!doctype html>/i, '') + '\n</template>',
      filename: 'index.vue',
    }]
  },
  postprocess([messages]) {
    return messages.map(message => ({
      ...message,
      line: message.line - 1,
      ...(message.endLine && { endLine: message.endLine - 1 }),
    }))
  },
}

const pendingCss = new Map()
const css = {
  preprocess(source, filename) {
    pendingCss.set(filename, cssCopy(source))
    return []
  },
  postprocess(_messages, filename) {
    const messages = pendingCss.get(filename)
    pendingCss.delete(filename)
    return messages.map(message => ({ ...message, severity: 2, ruleId: 'i18n/no-hardcoded-copy' }))
  },
}

export default { processors: { html, css }, rules: { 'no-hardcoded-copy': noHardcodedCopy } }
