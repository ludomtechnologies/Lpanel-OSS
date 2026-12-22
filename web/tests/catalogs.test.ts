import { readFileSync } from 'node:fs'

import { createParser } from '@intlify/message-compiler'
import { expect, test } from 'vitest'

function readCatalog(locale: string): Record<string, string> {
  const file = new URL(`../src/shared/locales/${locale}.json`, import.meta.url)
  return JSON.parse(readFileSync(file, 'utf8'))
}

function messageTokens(message: string, label: string) {
  const parser = createParser({
    onError(error) { throw new Error(`${label}: ${error.message}`) },
  })
  const { body } = parser.parse(message)
  const variants = 'cases' in body ? body.cases : [body]
  return variants.map(({ items }) => items
    .map(({ start, end }) => message.slice(start, end))
    .filter(token => token.startsWith('{') || token.startsWith('@'))
    .sort())
}

const english = readCatalog('en')
const mistranslations = /\b(?:itapon ang utos|tseke\p{L}*|cheque\p{L}*|mesa\p{L}*|octalo|exos|tumugtog)\b/iu

test('the English source catalog contains non-empty messages', () => {
  for (const [key, value] of Object.entries(english)) {
    expect(value, key).toEqual(expect.any(String))
    expect(value.trim(), key).not.toBe('')
  }
})

test.each(['fil', 'es'])('%s matches the English catalog', (locale) => {
  const catalog = readCatalog(locale)
  expect(Object.keys(catalog).sort()).toEqual(Object.keys(english).sort())

  for (const [key, source] of Object.entries(english)) {
    const label = `${locale}.${key}`
    const value = catalog[key]
    expect(value, label).toEqual(expect.any(String))
    expect(value.trim(), label).not.toBe('')
    expect(messageTokens(value, label), label).toEqual(messageTokens(source, `en.${key}`))
    expect(value, label).not.toMatch(mistranslations)
  }
})

test.each([
  ['fil', /magre-restart ang MariaDB/i, /authenticator app/i, /recovery code/i],
  ['es', /MariaDB se reiniciará/i, /aplicación de autenticación/i, /código de recuperación/i],
] as const)('%s names the restart and the required sign-in app', (locale, restart, app, recovery) => {
  const catalog = readCatalog(locale)
  expect(catalog.mariadbRestartsToPrepareRemoteAccessClientsWithAn).toMatch(restart)
  expect(catalog.yourPanelRequiresAnAuthenticatorAppBefore).toMatch(app)
  expect(catalog.scanTheQrCodeInYourAuthenticator).toMatch(app)
  expect(catalog.authenticatorOrRecoveryCode).toMatch(app)
  expect(catalog.authenticatorOrRecoveryCode).toMatch(recovery)
})
