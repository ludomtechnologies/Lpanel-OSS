import { readFileSync, readdirSync } from 'node:fs'

import { expect, test } from 'vitest'

const src = new URL('../src/', import.meta.url)
const landingRadii = new Map([
  ['.landing-cta, button', '.65rem'],
  ['.landing-card', '1rem'],
  ['.plan-badge', '1rem 0 .7rem 0'],
  ['.feature-card', '1rem'],
  ['.feature-icon', '.7rem'],
  ['.comparison-scroll', '1rem'],
  ['.final-cta', '1.2rem'],
  ['.field input', '.5rem'],
])
const floatingOverlays = new Map([
  ['admin/components/DashboardTrend.vue', new Set(['.trend-tooltip'])],
  ['shared/panel.css', new Set(['.toast-visible', '.page-overflow > .actions'])],
  ['shared/shell.css', new Set(['.menu-popover', '.app-dialog'])],
])
const radiusToken = /^(?:0|var\(--radius-(?:control|surface|status|circle)\))(?: (?:0|var\(--radius-(?:control|surface|status|circle)\))){0,3}$/
const radiusProperty = /border(?:-[\w-]+)?-radius/.source

test('authored styles use shared radii and reserve the shadow token for floating overlays', () => {
  const violations: string[] = []
  for (const file of readdirSync(src, { recursive: true, encoding: 'utf8' })) {
    if (!/\.(?:vue|css)$/.test(file) || file === 'shared/theme.css') continue
    const source = readFileSync(new URL(file, src), 'utf8')
    const styles = file.endsWith('.vue')
      ? [...source.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style>/g)].map((block) => block[1]).join('\n')
      : source
    if (/--(?:radius|shadow)-[\w-]+\s*:/.test(styles)) {
      violations.push(`${file} overrides a shared radius or shadow token`)
    }
    for (const [, selectors, declarations] of styles.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      const selector = selectors.trim()
      const properties = new RegExp(`(?:^|;)\\s*(${radiusProperty}|box-shadow)\\s*:\\s*([^;]+)`, 'gi')
      for (const [, property, rawValue] of declarations.matchAll(properties)) {
        const value = rawValue.trim()
        const allowed = property.toLowerCase() === 'box-shadow'
          ? value === 'var(--shadow-overlay)' && floatingOverlays.get(file)?.has(selector)
          : radiusToken.test(value) || (file === 'landing/landing.css' && landingRadii.get(selector) === value)
        if (!allowed) violations.push(`${file} ${selector} { ${property}: ${value} }`)
      }
    }
    if (file.endsWith('.vue') && /(?:borderRadius|boxShadow|border-radius|box-shadow)\s*:/i.test(source.replace(/<style\b[^>]*>[\s\S]*?<\/style>/g, ''))) {
      violations.push(`${file} has radius or shadow styling outside its stylesheet`)
    }
  }
  expect(violations).toEqual([])
})

function luminance(color: string) {
  if (color.length === 4) color = color.replace(/[0-9a-f]/g, (digit) => digit.repeat(2))
  const channels = [1, 3, 5].map((offset) => {
    const channel = Number.parseInt(color.slice(offset, offset + 2), 16) / 255
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  })
  return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722
}

test('input boundaries and visible focus have at least 3:1 contrast in both themes', () => {
  const theme = readFileSync(new URL('shared/theme.css', src), 'utf8')
  const [light, dark] = theme.split(":root[data-theme='dark']")
  for (const block of [light, dark]) {
    const token = (name: string) => {
      const value = block.match(new RegExp(`--${name}: ([^;]+);`))?.[1] ?? ''
      const alias = value.match(/^var\(--([\w-]+)\)$/)?.[1]
      return alias ? light.match(new RegExp(`--${alias}: (#[0-9a-f]{6});`))?.[1] ?? '' : value
    }
    for (const [foreground, backgrounds] of [
      ['control-border', ['surface', 'subtle', 'surface-raised']],
      ['focus', ['canvas', 'surface', 'surface-raised']],
    ] as const) {
      for (const background of backgrounds) {
        const a = luminance(token(foreground))
        const b = luminance(token(background))
        expect((Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05), `${foreground} against ${background}`).toBeGreaterThanOrEqual(3)
      }
    }
  }
})
