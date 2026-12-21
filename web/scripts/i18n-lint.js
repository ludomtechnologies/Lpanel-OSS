// User-facing copy is translated at the point where the UI consumes it.
const textAttributes = /^(?:aria-label|aria-description|aria-valuetext|title|alt|placeholder|data-label|label|description|help|legend|message|notice|text|empty(?:-title|-message|-description|-text|-label)?|loading(?:-text|-label)?|heading|error|detail|hint|caption|summary|eyebrow|confirm-label|cancel-label|copy-label|action-label|identifier-label|search-label|busy-label|fallback|subtitle|reason|input-label|retry-label|success-message)$/
const textProperties = /^(?:label|title|description|help|message|hint|caption|summary|emptyTitle|emptyText|placeholder|actionLabel|cancelLabel)$/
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
  'ssh -p', 'sha256=',
])
const technicalActions = new Set([
  'activate', 'auto_updates', 'chmod', 'compress', 'copy', 'core_auto_updates', 'create',
  'deactivate', 'delete', 'disable', 'disable_native_updates', 'enable', 'extract', 'file',
  'folder', 'install', 'move', 'object_cache_disable', 'object_cache_enable', 'object_cache_flush',
  'prepare', 'rename', 'update', 'update_core', 'upload', 'write_text',
])
const keyName = node => node?.name ?? node?.value
const isTechnical = value => technical.has(value) || examples.has(value) || /^[\d\s:.,/+-]+$/.test(value)

function outputStrings(node, visit) {
  if (node?.type === 'Literal' || node?.type === 'TemplateLiteral') visit(node)
  if (node?.type === 'ConditionalExpression') {
    outputStrings(node.consequent, visit)
    outputStrings(node.alternate, visit)
  }
  if (node?.type === 'LogicalExpression' && node.operator !== '&&') {
    outputStrings(node.left, visit)
    outputStrings(node.right, visit)
  } else if (node?.type === 'LogicalExpression') {
    outputStrings(node.right, visit)
  }
  if (node?.type === 'BinaryExpression' && node.operator === '+') {
    outputStrings(node.left, visit)
    outputStrings(node.right, visit)
  }
  if (node?.type === 'ArrayExpression') node.elements.forEach(element => outputStrings(element, visit))
}

const noHardcodedCopy = {
  meta: {
    type: 'problem',
    schema: [],
    messages: { translate: 'Move user-facing text to the locale catalog. Found {{text}}.' },
  },
  create(context) {
    const reported = new WeakSet()

    function check(node, value) {
      const text = value?.trim()
      if (text && /\p{L}/u.test(text) && !isTechnical(text) && !reported.has(node)) {
        reported.add(node)
        context.report({ node, messageId: 'translate', data: { text: JSON.stringify(text) } })
      }
    }

    function checkLiteral(node) {
      if (node.type === 'Literal' && typeof node.value === 'string') check(node, node.value)
      if (node.type === 'TemplateLiteral') check(node, node.quasis.map(part => part.value.cooked).join(' '))
    }

    const script = {
      Property(node) {
        const key = keyName(node.key)
        if (textProperties.test(key)) outputStrings(node.value, checkLiteral)
        if (key === 'action') {
          const confirmation = node.parent.properties.some(property => keyName(property.key) === 'run')
          outputStrings(node.value, literal => {
            if (confirmation || !technicalActions.has(literal.value)) checkLiteral(literal)
          })
        }
      },
      CallExpression(node) {
        const name = keyName(node.callee.property ?? node.callee)
        const messageIndex = ['useResource', 'apiErrorMessage', 'run'].includes(name) ? 1
          : node.callee.object?.name === 'toast' && name === 'show' ? 0 : -1
        if (messageIndex !== -1) outputStrings(node.arguments[messageIndex], checkLiteral)
      },
      Literal(node) {
        if (typeof node.value === 'string' && /^[A-Z][a-z]+ .*[^\s][.!?…]$/.test(node.value)) {
          checkLiteral(node)
        }
      },
    }

    return context.sourceCode.parserServices.defineTemplateBodyVisitor?.({
      VText(node) {
        check(node, node.value)
      },
      VAttribute(node) {
        if (!node.directive && node.value && (textAttributes.test(node.key.name)
          || (node.key.name === 'action' && node.parent.parent.rawName === 'ConfirmDialog'))) {
          check(node.value, node.value.value)
        }
      },
      VExpressionContainer(node) {
        const key = node.parent.key
        if (node.parent.type === 'VElement' || key?.name.name === 'text' || (key?.name.name === 'bind'
          && (textAttributes.test(key.argument?.name ?? '')
            || (key.argument?.name === 'action' && node.parent.parent.parent.rawName === 'ConfirmDialog')))) {
          outputStrings(node.expression, checkLiteral)
        }
      },
    }, script) ?? script
  },
}

export default { rules: { 'no-hardcoded-copy': noHardcodedCopy } }
