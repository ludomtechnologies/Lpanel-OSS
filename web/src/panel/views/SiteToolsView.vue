<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'
import { useSiteSettings, type SiteSettingsScope } from '../site-settings'

const props = defineProps<SiteSettingsScope>()
const api = useClientApi()
const toast = useToasts()
const { sites, site, chosenId } = useSiteSettings(api, props)
const { data, pending, error, refresh } = useResource(async (signal) => {
  const id = site.value?.id
  return id === undefined ? null : { id, view: await api.siteTools(id, signal) }
}, t('couldNotLoadSiteTools'))
const view = computed(() => data.value?.id === site.value?.id ? data.value?.view ?? null : null)
const { busy, run } = useAction()
const form = ref<ClientSchema['SiteToolsUpdate']>()

function load(value: ClientSchema['SiteToolsView'] | null) {
  form.value = value ? {
    revision: value.revision,
    redirects: value.redirects.map((rule) => ({ ...rule })),
    errors: value.errors.map((rule) => ({ ...rule })),
    protection: value.protection.map((rule) => ({ ...rule })),
  } : undefined
}

watch(view, load)
watch(() => site.value?.id, () => {
  load(null)
  void refresh()
})

function save() {
  const current = site.value
  if (!current?.editable || !view.value || !form.value || busy.value) return
  const body = {
    ...form.value,
    protection: form.value.protection.map(({ password, ...rule }) => ({ ...rule, password: password || null })),
  }
  void run(async (signal) => {
    const saved = await api.saveSiteTools(current.id, body, signal)
    if (signal.aborted) return
    if (site.value?.id === current.id) load(saved)
    toast.show(t('siteToolsSaved'))
  }, t('couldNotSaveSiteTools'))
}
</script>

<template>
  <section aria-labelledby="site-tools-title">
    <PageHeader :title="t('siteTools')" :description="t('manageRedirectsErrorPagesAndDirectoryAccess')" heading-id="site-tools-title" />
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <label v-if="props.siteId === undefined && sites.data.value?.length" class="field">{{ t('site2') }}
        <select :value="site?.id ?? ''" :disabled="busy" @change="chosenId = Number(($event.target as HTMLSelectElement).value)">
          <option v-if="!site" value="" disabled>{{ t('chooseASite') }}</option>
          <option v-for="row in sites.data.value" :key="row.id" :value="row.id">{{ row.domain }}</option>
        </select>
      </label>
      <EmptyState v-if="!site && props.siteId !== undefined" :title="t('thisSiteIsUnavailableForConfiguration')" />
      <EmptyState v-else-if="!site && !sites.data.value?.length" :title="t('youHaveNoSitesReadyToConfigure')" />
      <template v-if="site">
        <p v-if="props.siteId !== undefined">{{ t('siteDomain', { domain: site.domain }) }}</p>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <form v-if="form" class="client-surface client-form" @submit.prevent="save">
            <p v-if="!site.editable">{{ t('changesRequireAnActiveHostingAccount') }}</p>
            <fieldset :disabled="busy || !site.editable">
              <div class="form-scroll-area">
                <fieldset id="site-redirects">
                  <legend>{{ t('redirects') }}</legend>
                  <p>{{ t('prefixRulesMatchThePathAndIts') }}</p>
                  <div v-for="(rule, index) in form.redirects" :key="index" class="form-grid">
                    <label class="field">{{ t('sourcePath') }}<input v-model.trim="rule.path" required maxlength="200" :placeholder="t('old')"></label>
                    <label class="field">{{ t('match') }}
                      <select v-model="rule.mode"><option value="exact">{{ t('exactPath') }}</option><option value="prefix">{{ t('pathPrefix') }}</option></select>
                    </label>
                    <label class="field">{{ t('redirectType') }}
                      <select v-model="rule.status"><option :value="301">{{ t('value301Permanent') }}</option><option :value="302">{{ t('value302Temporary') }}</option></select>
                    </label>
                    <label class="field">{{ t('destination') }}<input v-model.trim="rule.target" required maxlength="512" :placeholder="t('new')"></label>
                    <button type="button" @click="form.redirects.splice(index, 1)">{{ t('removeRedirectValue', { value: index + 1 }) }}</button>
                  </div>
                  <button type="button" :disabled="form.redirects.length >= 10" @click="form.redirects.push({ path: '', mode: 'exact', status: 302, target: '' })">{{ t('addRedirect') }}</button>
                </fieldset>
                <fieldset id="site-error-pages">
                  <legend>{{ t('customErrorPages') }}</legend>
                  <p>{{ t('useAnHtmlOrTextFileIn') }}</p>
                  <div v-for="(rule, index) in form.errors" :key="index" class="form-grid">
                    <label class="field">{{ t('httpStatus') }}<input v-model.number="rule.status" type="number" min="400" max="599" required></label>
                    <label class="field">{{ t('pagePath') }}<input v-model.trim="rule.path" required maxlength="200" :placeholder="t('errors404Html')"></label>
                    <button type="button" @click="form.errors.splice(index, 1)">{{ t('removeErrorPageValue', { value: index + 1 }) }}</button>
                  </div>
                  <button type="button" :disabled="form.errors.length >= 10" @click="form.errors.push({ status: 404, path: '' })">{{ t('addErrorPage') }}</button>
                </fieldset>
                <fieldset id="site-directory-protection">
                  <legend>{{ t('directoryProtection') }}</legend>
                  <p>{{ t('visitorsNeedTheDirectoryLoginOverHttps') }}</p>
                  <div v-for="(rule, index) in form.protection" :key="index" class="form-grid">
                    <label class="field">{{ t('directoryPath') }}<input v-model.trim="rule.path" required maxlength="200" :placeholder="t('private')"></label>
                    <label class="field">{{ t('username') }}<input v-model="rule.username" required maxlength="32" autocomplete="off"></label>
                    <label class="field">{{ t('password') }}<input v-model="rule.password" type="password" minlength="12" maxlength="72" autocomplete="new-password"></label>
                    <button type="button" @click="form.protection.splice(index, 1)">{{ t('removeProtectionValue', { value: index + 1 }) }}</button>
                  </div>
                  <button type="button" :disabled="form.protection.length >= 10" @click="form.protection.push({ path: '', username: '' })">{{ t('protectADirectory') }}</button>
                </fieldset>
              </div>
              <div class="actions form-action-bar">
                <button class="primary" type="submit">{{ t('saveSiteTools') }}</button>
                <button type="button" @click="refresh">{{ t('reload') }}</button>
              </div>
            </fieldset>
          </form>
        </ResourceState>
      </template>
    </ResourceState>
  </section>
</template>
