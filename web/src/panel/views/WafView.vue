<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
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
const settings = useResource(async (signal) => {
  const id = site.value?.id
  return id === undefined ? null : { id, view: await api.waf(id, signal) }
}, t('couldNotLoadTheSiteFirewall'))
const view = computed(() => settings.data.value?.id === site.value?.id ? settings.data.value?.view : undefined)
const audit = useResource(async (signal) => {
  const id = site.value?.id
  return id === undefined || !view.value?.enabled ? null : { id, log: await api.wafAudit(id, signal) }
}, t('couldNotLoadFirewallAuditEvents'))
const entries = computed(() => audit.data.value?.id === site.value?.id ? audit.data.value?.log.entries : undefined)
const { busy, run } = useAction()
const form = ref<ClientSchema['WafSettings']>()
const excludedRules = ref('')
const formError = ref('')

watch(() => site.value?.id, () => {
  form.value = undefined
  formError.value = ''
  void settings.refresh()
  void audit.refresh()
})

function load(saved: ClientSchema['WafSettings']) {
  form.value = { ...saved }
  excludedRules.value = saved.exclusions.join(', ')
  formError.value = ''
}

watch(view, (value) => {
  if (value) {
    load(value.settings)
    void audit.refresh()
  }
})

function save() {
  const current = site.value
  if (!current?.editable || !view.value?.enabled || !form.value) return
  const values = excludedRules.value.split(/[\s,]+/).filter(Boolean)
  if (values.length > 50 || values.some((value) => !/^9\d{5}$/.test(value)) || new Set(values).size !== values.length) {
    formError.value = t('enterUpTo50DistinctCrsRule')
    return
  }
  formError.value = ''
  const body = { ...form.value, exclusions: values.map(Number) }
  void run(async (signal) => {
    const saved = await api.saveWaf(current.id, body, signal)
    if (signal.aborted) return
    if (site.value?.id === current.id) settings.data.value = { id: current.id, view: saved }
    toast.show(t('webFirewallSettingsSaved'))
  }, t('couldNotSaveWebFirewallSettings'))
}
</script>

<template>
  <section>
    <PageHeader :title="t('webFirewall')" :description="t('configureModsecurityWithTheOwaspCoreRule')" />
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
        <ResourceState :pending="settings.pending.value" :error="settings.error.value" @retry="settings.refresh">
          <p v-if="view?.inactive_reason" class="error" role="alert">{{ view.inactive_reason }}</p>
          <p v-if="view && !view.enabled">{{ t('yourServerAdministratorNeedsToEnableModsecurity') }}</p>
          <form v-else-if="form && view" class="client-surface client-form" @submit.prevent="save">
            <p v-if="!site.editable">{{ t('changesRequireAnActiveHostingAccount') }}</p>
            <fieldset :disabled="busy || !site.editable">
              <legend>{{ t('firewallSettings') }}</legend>
              <div class="form-scroll-area">
                <label class="field">{{ t('mode') }}
                  <select id="waf-mode" v-model="form.mode">
                    <option value="off">{{ t('off') }}</option>
                    <option value="detection_only">{{ t('detectionOnly') }}</option>
                    <option value="on">{{ t('on') }}</option>
                  </select>
                </label>
                <label class="field">{{ t('paranoiaLevel') }}
                  <select id="waf-paranoia" v-model="form.paranoia_level">
                    <option v-for="level in 4" :key="level" :value="level">{{ level }}</option>
                  </select>
                </label>
                <label class="field">{{ t('excludedRuleIds') }}
                  <textarea id="waf-exclusions" v-model="excludedRules" maxlength="500" aria-describedby="waf-exclusion-help" />
                </label>
                <p id="waf-exclusion-help">{{ t('separateCrsRuleIdsWithCommasOr') }}</p>
              </div>
              <p v-if="formError" role="alert" class="error">{{ formError }}</p>
              <div class="actions form-action-bar">
                <button class="primary" type="submit">{{ t('saveFirewallSettings') }}</button>
              </div>
            </fieldset>
          </form>
        </ResourceState>
        <section v-if="view?.enabled" class="client-surface" aria-labelledby="waf-audit-title">
          <h2 id="waf-audit-title">{{ t('recentAuditEvents') }}</h2>
          <button type="button" :disabled="audit.pending.value" @click="audit.refresh">{{ t('refreshEvents') }}</button>
          <ResourceState :pending="audit.pending.value" :error="audit.error.value" @retry="audit.refresh">
            <DataTable v-if="entries?.length" :label="t('firewallAuditEvents')" :rows="entries"
              :search-text="entry => [entry.client_ip, entry.path, ...entry.rule_ids].join(' ')" v-slot="{ rows }">
                <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('time') }}</th><th role="columnheader" scope="col">{{ t('clientIp') }}</th><th role="columnheader" scope="col">{{ t('request') }}</th><th role="columnheader" scope="col">{{ t('status') }}</th><th role="columnheader" scope="col">{{ t('ruleIds') }}</th></tr></thead>
                <tbody role="rowgroup">
                  <tr role="row" v-for="(entry, index) in rows" :key="index">
                    <td role="cell" :data-label="t('time')">{{ entry.time }}</td><td role="cell" :data-label="t('clientIp')">{{ entry.client_ip ?? '—' }}</td>
                    <td role="cell" :data-label="t('request')">{{ entry.method }} {{ entry.path }}</td><td role="cell" :data-label="t('status')">{{ entry.status ?? '—' }}</td>
                    <td role="cell" :data-label="t('ruleIds')">{{ entry.rule_ids.join(', ') || '—' }}</td>
                  </tr>
                </tbody>
            </DataTable>
            <p v-else>{{ t('noRecentAuditEvents') }}</p>
          </ResourceState>
        </section>
      </template>
    </ResourceState>
  </section>
</template>
