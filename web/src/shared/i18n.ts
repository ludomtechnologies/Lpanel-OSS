import { watch } from 'vue'
import { createI18n } from 'vue-i18n'

import type { components } from './api/schema'
import en from './locales/en.json'

export type Locale = NonNullable<components['schemas']['UserView']['locale']>
export const defaultLocale: Locale = 'en'
export const localeLabels = {
  en: 'English', 'en-GB': 'English (UK)', fil: 'Filipino', es: 'Español',
} satisfies Record<Locale, string>

const messages: Partial<Record<Locale, Record<string, string>>> = { en }
export const i18n = createI18n({
  legacy: false,
  locale: defaultLocale,
  fallbackLocale: defaultLocale,
  fallbackWarn: false,
  missingWarn: false,
  messages,
})

export type MessageKey = keyof typeof en

export function isMessageKey(value: unknown): value is MessageKey {
  return typeof value === 'string' && Object.hasOwn(en, value)
}

export function t(key: MessageKey, values: Record<string, unknown> = {}, plural?: number): string {
  return plural === undefined ? i18n.global.t(key, values) : i18n.global.t(key, values, plural)
}

const loaders = {
  'en-GB': () => import('./locales/en-GB.json'),
  fil: () => import('./locales/fil.json'),
  es: () => import('./locales/es.json'),
} satisfies Record<Exclude<Locale, 'en'>, () => Promise<unknown>>

export async function loadLocale(locale: Locale) {
  if (locale !== 'en' && !i18n.global.availableLocales.includes(locale)) {
    i18n.global.setLocaleMessage(locale, (await loaders[locale]()).default)
  }
}

export function followLocale(source: () => Locale | null | undefined) {
  watch(source, async (value, _previous, onCleanup) => {
    let active = true
    onCleanup(() => { active = false })
    let locale = value && Object.hasOwn(localeLabels, value) ? value : defaultLocale
    try {
      await loadLocale(locale)
    } catch {
      locale = defaultLocale
    }
    if (!active) return
    i18n.global.locale.value = locale
    const root = globalThis.document?.documentElement
    if (root) root.lang = locale
  }, { immediate: true })
}
