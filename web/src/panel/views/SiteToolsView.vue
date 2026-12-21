<script setup lang="ts">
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
}, 'Could not load site tools.')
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
    toast.show('Site tools saved.')
  }, 'Could not save site tools.')
}
</script>

<template>
  <section aria-labelledby="site-tools-title">
    <PageHeader title="Site tools" description="Manage redirects, error pages, and directory access." heading-id="site-tools-title" />
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <label v-if="props.siteId === undefined && sites.data.value?.length" class="field">Site
        <select :value="site?.id ?? ''" :disabled="busy" @change="chosenId = Number(($event.target as HTMLSelectElement).value)">
          <option v-if="!site" value="" disabled>Choose a site</option>
          <option v-for="row in sites.data.value" :key="row.id" :value="row.id">{{ row.domain }}</option>
        </select>
      </label>
      <EmptyState v-if="!site && props.siteId !== undefined" title="This site is unavailable for configuration." />
      <EmptyState v-else-if="!site && !sites.data.value?.length" title="You have no sites ready to configure." />
      <template v-if="site">
        <p v-if="props.siteId !== undefined">Site: {{ site.domain }}</p>
        <ResourceState :pending="pending" :error="error" @retry="refresh">
          <form v-if="form" class="client-surface client-form" @submit.prevent="save">
            <p v-if="!site.editable">Changes require an active hosting account.</p>
            <fieldset :disabled="busy || !site.editable">
              <div class="form-scroll-area">
                <fieldset id="site-redirects">
                  <legend>Redirects</legend>
                  <p>Prefix rules match the path and its descendants. Every match goes to the URL you enter.</p>
                  <div v-for="(rule, index) in form.redirects" :key="index" class="form-grid">
                    <label class="field">Source path<input v-model.trim="rule.path" required maxlength="200" placeholder="/old"></label>
                    <label class="field">Match
                      <select v-model="rule.mode"><option value="exact">Exact path</option><option value="prefix">Path prefix</option></select>
                    </label>
                    <label class="field">Redirect type
                      <select v-model="rule.status"><option :value="301">301 Permanent</option><option :value="302">302 Temporary</option></select>
                    </label>
                    <label class="field">Destination<input v-model.trim="rule.target" required maxlength="512" placeholder="/new"></label>
                    <button type="button" @click="form.redirects.splice(index, 1)">Remove redirect {{ index + 1 }}</button>
                  </div>
                  <button type="button" :disabled="form.redirects.length >= 10" @click="form.redirects.push({ path: '', mode: 'exact', status: 302, target: '' })">Add redirect</button>
                </fieldset>
                <fieldset id="site-error-pages">
                  <legend>Custom error pages</legend>
                  <p>Use an HTML or text file in your site’s document root.</p>
                  <div v-for="(rule, index) in form.errors" :key="index" class="form-grid">
                    <label class="field">HTTP status<input v-model.number="rule.status" type="number" min="400" max="599" required></label>
                    <label class="field">Page path<input v-model.trim="rule.path" required maxlength="200" placeholder="/errors/404.html"></label>
                    <button type="button" @click="form.errors.splice(index, 1)">Remove error page {{ index + 1 }}</button>
                  </div>
                  <button type="button" :disabled="form.errors.length >= 10" @click="form.errors.push({ status: 404, path: '' })">Add error page</button>
                </fieldset>
                <fieldset id="site-directory-protection">
                  <legend>Directory protection</legend>
                  <p>Visitors need the directory login over HTTPS. Leave an existing password blank to keep it.</p>
                  <div v-for="(rule, index) in form.protection" :key="index" class="form-grid">
                    <label class="field">Directory path<input v-model.trim="rule.path" required maxlength="200" placeholder="/private"></label>
                    <label class="field">Username<input v-model="rule.username" required maxlength="32" autocomplete="off"></label>
                    <label class="field">Password<input v-model="rule.password" type="password" minlength="12" maxlength="72" autocomplete="new-password"></label>
                    <button type="button" @click="form.protection.splice(index, 1)">Remove protection {{ index + 1 }}</button>
                  </div>
                  <button type="button" :disabled="form.protection.length >= 10" @click="form.protection.push({ path: '', username: '' })">Protect a directory</button>
                </fieldset>
              </div>
              <div class="actions form-action-bar">
                <button class="primary" type="submit">Save site tools</button>
                <button type="button" @click="refresh">Reload</button>
              </div>
            </fieldset>
          </form>
        </ResourceState>
      </template>
    </ResourceState>
  </section>
</template>
