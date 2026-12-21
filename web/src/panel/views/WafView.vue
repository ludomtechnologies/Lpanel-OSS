<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'
import { useClientApi, type ClientSchema } from '../api'

const props = defineProps<{ siteId?: number }>()
const api = useClientApi()
const toast = useToasts()
const sites = useResource(async (signal) => {
  const [sites, accounts] = await Promise.all([api.sites(signal), api.accounts(signal)])
  const active = new Set(accounts.filter(({ status }) => status === 'active').map(({ id }) => id))
  return sites.filter(({ pending_action }) => pending_action === null)
    .map((site) => ({ ...site, editable: active.has(site.account_id) }))
}, 'Could not load your sites.')
const chosenId = ref<number>()
const site = computed(() => props.siteId === undefined
  ? sites.data.value?.find(({ id }) => id === chosenId.value) ?? sites.data.value?.[0]
  : sites.data.value?.find(({ id }) => id === props.siteId))
const settings = useResource(async (signal) => {
  const id = site.value?.id
  return id === undefined ? null : { id, view: await api.waf(id, signal) }
}, 'Could not load the site firewall.')
const view = computed(() => settings.data.value?.id === site.value?.id ? settings.data.value?.view : undefined)
const audit = useResource(async (signal) => {
  const id = site.value?.id
  return id === undefined || !view.value?.enabled ? null : { id, log: await api.wafAudit(id, signal) }
}, 'Could not load firewall audit events.')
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
    formError.value = 'Enter up to 50 distinct CRS rule IDs between 900000 and 999999.'
    return
  }
  formError.value = ''
  const body = { ...form.value, exclusions: values.map(Number) }
  void run(async (signal) => {
    const saved = await api.saveWaf(current.id, body, signal)
    if (signal.aborted) return
    if (site.value?.id === current.id) settings.data.value = { id: current.id, view: saved }
    toast.show('Web firewall settings saved.')
  }, 'Could not save web firewall settings.')
}
</script>

<template>
  <section>
    <PageHeader title="Web firewall" description="Configure ModSecurity with the OWASP Core Rule Set and view recent audit events." />
    <ResourceState :pending="sites.pending.value" :error="sites.error.value" @retry="sites.refresh">
      <EmptyState v-if="!site" title="You have no sites ready to configure." />
      <template v-else>
        <label v-if="props.siteId === undefined" class="field">Site
          <select :value="site.id" :disabled="busy" @change="chosenId = Number(($event.target as HTMLSelectElement).value)">
            <option v-for="row in sites.data.value" :key="row.id" :value="row.id">{{ row.domain }}</option>
          </select>
        </label>
        <ResourceState :pending="settings.pending.value" :error="settings.error.value" @retry="settings.refresh">
          <p v-if="view?.inactive_reason" class="error" role="alert">{{ view.inactive_reason }}</p>
          <p v-if="view && !view.enabled">Your server administrator needs to enable ModSecurity.</p>
          <form v-else-if="form && view" class="client-surface client-form" @submit.prevent="save">
            <p v-if="!site.editable">Changes require an active hosting account.</p>
            <fieldset :disabled="busy || !site.editable">
              <legend>Firewall settings</legend>
              <div class="form-scroll-area">
                <label class="field">Mode
                  <select v-model="form.mode">
                    <option value="off">Off</option>
                    <option value="detection_only">Detection only</option>
                    <option value="on">On</option>
                  </select>
                </label>
                <label class="field">Paranoia level
                  <select v-model="form.paranoia_level">
                    <option v-for="level in 4" :key="level" :value="level">{{ level }}</option>
                  </select>
                </label>
                <label class="field">Excluded rule IDs
                  <textarea v-model="excludedRules" maxlength="500" aria-describedby="waf-exclusion-help" />
                </label>
                <p id="waf-exclusion-help">Separate CRS rule IDs with commas or spaces.</p>
              </div>
              <p v-if="formError" role="alert" class="error">{{ formError }}</p>
              <div class="actions form-action-bar">
                <button class="primary" type="submit">Save firewall settings</button>
              </div>
            </fieldset>
          </form>
        </ResourceState>
        <section v-if="view?.enabled" class="client-surface" aria-labelledby="waf-audit-title">
          <h2 id="waf-audit-title">Recent audit events</h2>
          <button type="button" :disabled="audit.pending.value" @click="audit.refresh">Refresh events</button>
          <ResourceState :pending="audit.pending.value" :error="audit.error.value" @retry="audit.refresh">
            <DataTable v-if="entries?.length" label="Firewall audit events" :rows="entries"
              :search-text="entry => [entry.client_ip, entry.path, ...entry.rule_ids].join(' ')" v-slot="{ rows }">
                <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Time</th><th role="columnheader" scope="col">Client IP</th><th role="columnheader" scope="col">Request</th><th role="columnheader" scope="col">Status</th><th role="columnheader" scope="col">Rule IDs</th></tr></thead>
                <tbody role="rowgroup">
                  <tr role="row" v-for="(entry, index) in rows" :key="index">
                    <td role="cell" data-label="Time">{{ entry.time }}</td><td role="cell" data-label="Client IP">{{ entry.client_ip ?? '—' }}</td>
                    <td role="cell" data-label="Request">{{ entry.method }} {{ entry.path }}</td><td role="cell" data-label="Status">{{ entry.status ?? '—' }}</td>
                    <td role="cell" data-label="Rule IDs">{{ entry.rule_ids.join(', ') || '—' }}</td>
                  </tr>
                </tbody>
            </DataTable>
            <p v-else>No recent audit events.</p>
          </ResourceState>
        </section>
      </template>
    </ResourceState>
  </section>
</template>
