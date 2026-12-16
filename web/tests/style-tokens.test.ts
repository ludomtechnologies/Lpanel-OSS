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

function channels(color: string) {
  if (color.length === 4) color = color.replace(/[0-9a-f]/g, (digit) => digit.repeat(2))
  return [1, 3, 5].map((offset) => Number.parseInt(color.slice(offset, offset + 2), 16) / 255)
}

function luminance(color: string) {
  const [red, green, blue] = channels(color).map((channel) => {
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
  })
  return red * 0.2126 + green * 0.7152 + blue * 0.0722
}

function contrast(foreground: string, background: string) {
  const a = luminance(foreground)
  const b = luminance(background)
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
}

const theme = readFileSync(new URL('shared/theme.css', src), 'utf8')
const [light, dark] = theme.split(":root[data-theme='dark']")

function themeToken(block: string, name: string): string {
  const definition = new RegExp(`--${name}: ([^;]+);`)
  const value = block.match(definition)?.[1] ?? light.match(definition)?.[1] ?? ''
  const alias = value.match(/^var\(--([\w-]+)\)$/)?.[1]
  return alias ? themeToken(block, alias) : value
}

test('input boundaries and visible focus have at least 3:1 contrast in both themes', () => {
  for (const block of [light, dark]) {
    for (const [foreground, backgrounds] of [
      ['control-border', ['surface', 'subtle', 'surface-raised']],
      ['focus', ['canvas', 'surface', 'surface-raised']],
    ] as const) {
      for (const background of backgrounds) {
        expect(contrast(themeToken(block, foreground), themeToken(block, background)),
          `${foreground} against ${background}`).toBeGreaterThanOrEqual(3)
      }
    }
  }
})

test('panel and storefront tokens contain no indigo or violet hex colors', () => {
  const landing = readFileSync(new URL('landing/landing.css', src), 'utf8')
  const violetTokens = [...`${theme}\n${landing}`.matchAll(/(--[\w-]+):\s*([^;]+);/g)].flatMap(([, name, value]) => {
    return [...value.matchAll(/#([0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{4}|[0-9a-f]{3})\b/gi)].flatMap(([, hex]) => {
      const [red, green, blue] = channels(`#${hex.slice(0, hex.length <= 4 ? 3 : 6).toLowerCase()}`)
      // Saturated colors with blue >= red >= green have hues from 240° to 300°.
      return blue >= red && red >= green && (blue - green) / blue >= .18 ? [`${name}: #${hex}`] : []
    })
  })
  expect(violetTokens).toEqual([])
})

test('primary and destructive actions are distinct and interactive text meets AA in both themes', () => {
  for (const [label, block] of [['light', light], ['dark', dark]]) {
    const token = (name: string) => themeToken(block, name)
    const primaryStates = ['primary', 'primary-hover', 'primary-active']
    for (const state of primaryStates) {
      expect(token(state), `${state} in ${label}`).not.toBe(token('danger-action'))
    }
    for (const [foreground, backgrounds] of [
      ['on-primary', primaryStates],
      ['link', ['canvas', 'surface', 'surface-raised', 'subtle', 'hover', 'accent-bg']],
      ['accent-text', ['accent-bg']],
      ['danger-action', ['surface', 'danger-bg']],
    ] as const) {
      for (const background of backgrounds) {
        expect(contrast(token(foreground), token(background)),
          `${foreground} against ${background} in ${label}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  }
})
