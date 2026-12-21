<script setup lang="ts">
import { usePanelApi } from '../api/panel'
import { loadLocale, localeLabels, t, type Locale } from '../i18n'
import { useAction } from '../resource'
import { useSessionStore } from '../session'

const api = usePanelApi()
const session = useSessionStore()
const { busy, run } = useAction()

function changeLocale(event: globalThis.Event) {
  const select = event.currentTarget as globalThis.HTMLSelectElement
  const value = select.value
  const user = session.user
  const token = session.csrfToken
  select.value = user?.locale ?? ''
  if (!user || !token || (value && !Object.hasOwn(localeLabels, value))) return
  const locale = value ? value as Locale : null
  void run(async (signal) => {
    if (locale) await loadLocale(locale)
    if (signal.aborted || session.user?.id !== user.id || session.csrfToken !== token) return
    const updated = await api.saveLocale(locale, token, signal)
    if (!signal.aborted && updated.id === user.id && session.csrfToken === token) {
      session.user = updated
    }
  }, t('languageSaveFailed'), false)
}
</script>

<template>
  <label class="field account-language">
    {{ t('language') }}
    <select :value="session.user?.locale ?? ''" :disabled="busy || !session.csrfToken" @change="changeLocale">
      <option value="">{{ t('useDefaultLanguage') }}</option>
      <option v-for="(label, locale) in localeLabels" :key="locale" :value="locale" :lang="locale">{{ label }}</option>
    </select>
  </label>
</template>

<style scoped>
.account-language { margin: .35rem; }
.account-language select { width: 100%; }
</style>
