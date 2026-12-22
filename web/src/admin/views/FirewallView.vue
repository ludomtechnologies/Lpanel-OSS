<script setup lang="ts">
import { formatDate } from '../../shared/format'
import { t } from '../../shared/i18n'

import { computed, onScopeDispose, ref, watch } from 'vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { splitLines, useAction, useResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useResource(api.firewall, () => t('couldNotLoadTheFirewall'))
const { busy, run } = useAction()
const enabled = ref(false)
const defaultDrop = ref(true)
const bruteForce = ref(true)
const ports = ref('')
const allow = ref('')
const deny = ref('')
const notice = ref('')
const locked = computed(() => pending.value || busy.value)
const sourceNames = { ssh: 'SSH', nginx: 'Nginx', postfix: 'Postfix', dovecot: 'Dovecot', get panel() { return t('panelLogin') } }
let expiryTimer: ReturnType<typeof globalThis.setTimeout> | undefined

watch(data, (status, previous) => {
  globalThis.clearTimeout(expiryTimer)
  if (!status) return
  if (status.revision !== previous?.revision) {
    const policy = status.pending?.policy ?? status.policy
    enabled.value = policy.enabled
    defaultDrop.value = policy.default_drop
    bruteForce.value = policy.brute_force
    ports.value = policy.tcp_ports.join(', ')
    allow.value = policy.allow.join('\n')
    deny.value = policy.deny.join('\n')
  }
  if (status.pending) {
    expiryTimer = globalThis.setTimeout(async () => {
      await refresh()
      if (data.value && !data.value.pending) notice.value = t('thePreviousFirewallRulesWereRestored')
    }, (status.pending.remaining_seconds + 1) * 1000)
  }
})
onScopeDispose(() => globalThis.clearTimeout(expiryTimer))

function stage() {
  const status = data.value
  if (!status || status.pending || locked.value) return
  notice.value = ''
  const portList = ports.value.trim().split(/[\s,]+/).filter(Boolean)
  if (portList.some((port) => !/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
    notice.value = t('enterValidTcpPortNumbersBetween1And65535')
    return
  }
  void run(async (signal) => {
    const result = await api.stageFirewall({
      revision: status.revision,
      policy: {
        enabled: enabled.value, default_drop: defaultDrop.value, brute_force: bruteForce.value,
        tcp_ports: [...new Set(portList.map(Number))], allow: splitLines(allow.value), deny: splitLines(deny.value),
      },
    }, signal)
    if (!signal.aborted) data.value = result
  }, t('couldNotApplyTheFirewallChanges'))
}

function decide(keep: boolean) {
  const status = data.value
  if (!status?.pending || locked.value) return
  void run(async (signal) => {
    const result = await api.decideFirewall(keep, { revision: status.revision }, signal)
    if (signal.aborted) return
    data.value = result
    notice.value = keep ? t('firewallChangesKept') : t('thePreviousFirewallRulesWereRestored')
  }, t('couldNotFinishTheFirewallChangeRefreshTheFirewall'))
}

function unban(ip: string) {
  if (locked.value || data.value?.pending) return
  void run(async (signal) => {
    const result = await api.unbanFirewallIp(ip, signal)
    if (signal.aborted) return
    data.value = result
    notice.value = t('temporaryBanRemovedForIp', { ip })
  }, t('couldNotRemoveTheBan'))
}

function expiry(seconds: number) {
  return formatDate(seconds * 1000)
}
</script>

<template>
  <section>
    <PageHeader :title="t('firewall')" :description="t('controlIncomingTrafficAndReviewTemporaryBansForFailed')">
      <button type="button" :disabled="locked" @click="refresh">{{ t('refresh') }}</button>
    </PageHeader>
    <p v-if="notice" role="status">{{ notice }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <section v-if="data.pending" class="admin-surface" aria-labelledby="firewall-review">
          <h3 id="firewall-review">{{ t('confirmFirewallChanges') }}</h3>
          <p>{{ t('thePreviousRulesWillReturnAtValueUnlessYou', { value: expiry(data.pending.expires_at) }) }}</p>
          <p v-if="data.pending.protected_ip">{{ t('panelAccessIsProtectedFor') }} <code>{{ data.pending.protected_ip }}</code>.</p>
          <div class="actions">
            <button type="button" class="primary" :disabled="locked" @click="decide(true)">{{ t('keepChanges') }}</button>
            <button type="button" :disabled="locked" @click="decide(false)">{{ t('rollBackNow') }}</button>
          </div>
        </section>
        <form class="admin-surface admin-form" @submit.prevent="stage">
          <h3 id="firewall-rules">{{ t('trafficRules') }}</h3>
          <fieldset :disabled="locked || !!data.pending">
            <label class="field">
              <span><input id="firewall-enabled" v-model="enabled" type="checkbox"> {{ t('enableFirewall') }}</span>
            </label>
            <label class="field">{{ t('defaultPolicy') }}
              <select id="firewall-default-policy" v-model="defaultDrop">
                <option :value="true">{{ t('dropIncomingTrafficOutsideTheRulesBelow') }}</option>
                <option :value="false">{{ t('acceptIncomingTrafficOutsideTheRulesBelow') }}</option>
              </select>
            </label>
            <label class="field">{{ t('allowedTcpPorts') }}
              <input v-model="ports" type="text" placeholder="22, 80, 443">
              <small>{{ t('separatePortNumbersWithCommasIncludeYourSshPort') }}</small>
            </label>
            <div class="form-grid">
              <label class="field">{{ t('allowedIpAddressesAndCidrs') }}
                <textarea v-model="allow" rows="4" spellcheck="false" :placeholder="t('oneAddressOrCidrPerLine')" />
                <small>{{ t('theseSourcesCanReachAllPortsAndBypassTemporary') }}</small>
              </label>
              <label class="field">{{ t('deniedIpAddressesAndCidrs') }}
                <textarea v-model="deny" rows="4" spellcheck="false" :placeholder="t('oneAddressOrCidrPerLine')" />
                <small>{{ t('denyRulesMatchTheIpThatConnectsToThis') }}</small>
              </label>
            </div>
            <label class="field">
              <span><input v-model="bruteForce" type="checkbox"> {{ t('banSourcesFor15MinutesAfterRepeatedAuthenticationFailures') }}</span>
              <small>{{ t('networkBansApplyToDirectConnectionsProxiedPanelSign') }}</small>
            </label>
            <button type="submit" class="primary">{{ t('applyFor90Seconds') }}</button>
          </fieldset>
        </form>
        <section class="admin-surface" aria-labelledby="firewall-bans">
          <h3 id="firewall-bans">{{ t('temporaryBans') }}</h3>
          <DataTable v-if="data.bans.length" :label="t('temporaryBans')">
            <thead role="rowgroup"><tr role="row">
              <th role="columnheader" scope="col">{{ t('ipAddress') }}</th><th role="columnheader" scope="col">{{ t('source') }}</th>
              <th role="columnheader" scope="col">{{ t('expires') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th>
            </tr></thead>
            <tbody role="rowgroup">
              <tr v-for="ban in data.bans" :key="ban.ip" role="row">
                <th role="rowheader" scope="row" class="mono">{{ ban.ip }}</th>
                <td role="cell" :data-label="t('source')">{{ sourceNames[ban.source] }}</td>
                <td role="cell" :data-label="t('expires')">{{ expiry(ban.expires_at) }}</td>
                <td role="cell" :data-label="t('actions')">
                  <button type="button" :disabled="locked || !!data.pending" :aria-label="t('unbanIp', { ip: ban.ip })" @click="unban(ban.ip)">{{ t('unban') }}</button>
                </td>
              </tr>
            </tbody>
          </DataTable>
          <EmptyState v-else :title="t('noActiveBans')" />
        </section>
      </template>
    </ResourceState>
  </section>
</template>
