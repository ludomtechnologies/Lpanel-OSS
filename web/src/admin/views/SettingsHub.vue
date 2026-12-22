<script setup lang="ts">
import { t } from '../../shared/i18n'

import { Bell, AppWindow, Boxes, Database, Globe, Mail, MonitorCog, Settings2, Shield, Terminal, Upload } from '@lucide/vue'
import { computed, onMounted, onScopeDispose, provide, type Ref } from 'vue'
import { RouterLink, RouterView, onBeforeRouteLeave, onBeforeRouteUpdate, useRoute, useRouter } from 'vue-router'

import PageHeader from '../../shared/components/PageHeader.vue'
import { isTwoFactorRoute } from '../../shared/router'
import { settingsDraftsKey } from '../settings-form'
import { settingsName, settingsSections } from '../settings-sections'

const route = useRoute()
const router = useRouter()
const section = computed(() => settingsSections.find(({ id }) => settingsName(id) === route.name) ?? settingsSections[0])
const drafts = new Set<Readonly<Ref<boolean>>>()
provide(settingsDraftsKey, drafts)
const isDirty = () => [...drafts].some((draft) => draft.value)
const mayLeave = () => !isDirty() || globalThis.confirm(t('discardUnsavedSettingsChanges'))
onBeforeRouteLeave((to) => isTwoFactorRoute(to.name) || mayLeave())
onBeforeRouteUpdate((to, from) => to.name === from.name || mayLeave())

function unload(event: globalThis.BeforeUnloadEvent) {
  if (!isDirty()) return
  event.preventDefault()
  event.returnValue = ''
}
onMounted(() => globalThis.addEventListener?.('beforeunload', unload))
onScopeDispose(() => globalThis.removeEventListener?.('beforeunload', unload))

const groups = computed(() => [
  { label: t('panel'), items: ['general', 'landing', 'email', 'webmail', 'notifications'] },
  { label: t('hosting'), items: ['quick-apps', 'php', 'app-runtimes', 'ftp'] },
  { label: t('securityTools'), items: ['modsecurity', 'ssh', 'phpmyadmin'] },
].map(({ label, items }) => ({ label, items: settingsSections.filter(({ id }) => items.includes(id)) })))
const icons = { general: Settings2, landing: Globe, email: Mail, webmail: Mail, notifications: Bell, 'quick-apps': AppWindow, php: MonitorCog,
  'app-runtimes': Boxes, ftp: Upload, modsecurity: Shield, ssh: Terminal, phpmyadmin: Database }

async function select(event: globalThis.Event) {
  const input = event.target as globalThis.HTMLSelectElement
  try {
    await router.push({ name: settingsName(input.value) })
  } finally {
    input.value = section.value.id
  }
}
</script>

<template>
  <section>
    <PageHeader :title="section.label" :description="section.description" />
    <div class="settings-layout">
      <nav :aria-label="t('settingsSections')" class="settings-nav">
        <div v-for="group in groups" :key="group.label" class="settings-nav-group">
          <h2>{{ group.label }}</h2>
          <RouterLink v-for="item in group.items" :key="item.id" :to="{ name: settingsName(item.id) }">
            <component :is="icons[item.id]" :size="16" aria-hidden="true" /> {{ item.label }}
          </RouterLink>
        </div>
      </nav>
      <label class="field settings-select">{{ t('settingsSection') }}
        <select :value="section.id" @change="select">
          <optgroup v-for="group in groups" :key="group.label" :label="group.label">
            <option v-for="item in group.items" :key="item.id" :value="item.id">{{ item.label }}</option>
          </optgroup>
        </select>
      </label>
      <div class="settings-content">
        <RouterView :key="section.id" />
      </div>
    </div>
  </section>
</template>
