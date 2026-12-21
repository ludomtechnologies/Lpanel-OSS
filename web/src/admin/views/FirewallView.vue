<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import DataTable from '../../shared/components/DataTable.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAdminApi } from '../api'
import { splitLines, useAction, useResource } from '../resource'

const api = useAdminApi()
const { data, pending, error, refresh } = useResource(api.firewall, 'Could not load the firewall.')
const { busy, run } = useAction()
const enabled = ref(false)
const defaultDrop = ref(true)
const bruteForce = ref(true)
const ports = ref('')
const allow = ref('')
const deny = ref('')
const notice = ref('')
const locked = computed(() => pending.value || busy.value)
const sourceNames = { ssh: 'SSH', nginx: 'Nginx', postfix: 'Postfix', dovecot: 'Dovecot', panel: 'Panel login' }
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
      if (data.value && !data.value.pending) notice.value = 'The previous firewall rules were restored.'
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
    notice.value = 'Enter valid TCP port numbers between 1 and 65535.'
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
  }, 'Could not apply the firewall changes.')
}

function decide(keep: boolean) {
  const status = data.value
  if (!status?.pending || locked.value) return
  void run(async (signal) => {
    const result = await api.decideFirewall(keep, { revision: status.revision }, signal)
    if (signal.aborted) return
    data.value = result
    notice.value = keep ? 'Firewall changes kept.' : 'The previous firewall rules were restored.'
  }, 'Could not finish the firewall change. Refresh the firewall status.')
}

function unban(ip: string) {
  if (locked.value || data.value?.pending) return
  void run(async (signal) => {
    const result = await api.unbanFirewallIp(ip, signal)
    if (signal.aborted) return
    data.value = result
    notice.value = `Temporary ban removed for ${ip}.`
  }, 'Could not remove the ban.')
}

function expiry(seconds: number) {
  return new Date(seconds * 1000).toLocaleString()
}
</script>

<template>
  <section>
    <PageHeader title="Firewall" description="Control incoming traffic and review temporary bans for failed sign-ins.">
      <button type="button" :disabled="locked" @click="refresh">Refresh</button>
    </PageHeader>
    <p v-if="notice" role="status">{{ notice }}</p>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <section v-if="data.pending" class="admin-surface" aria-labelledby="firewall-review">
          <h3 id="firewall-review">Confirm firewall changes</h3>
          <p>The previous rules will return at {{ expiry(data.pending.expires_at) }} unless you keep these changes.</p>
          <p v-if="data.pending.protected_ip">Panel access is protected for <code>{{ data.pending.protected_ip }}</code>.</p>
          <div class="actions">
            <button type="button" class="primary" :disabled="locked" @click="decide(true)">Keep changes</button>
            <button type="button" :disabled="locked" @click="decide(false)">Roll back now</button>
          </div>
        </section>
        <form class="admin-surface admin-form" @submit.prevent="stage">
          <h3 id="firewall-rules">Traffic rules</h3>
          <fieldset :disabled="locked || !!data.pending">
            <label class="field">
              <span><input id="firewall-enabled" v-model="enabled" type="checkbox"> Enable firewall</span>
            </label>
            <label class="field">Default policy
              <select id="firewall-default-policy" v-model="defaultDrop">
                <option :value="true">Drop incoming traffic outside the rules below</option>
                <option :value="false">Accept incoming traffic outside the rules below</option>
              </select>
            </label>
            <label class="field">Allowed TCP ports
              <input v-model="ports" type="text" placeholder="22, 80, 443">
              <small>Separate port numbers with commas. Include your SSH port to keep remote terminal access.</small>
            </label>
            <div class="form-grid">
              <label class="field">Allowed IP addresses and CIDRs
                <textarea v-model="allow" rows="4" spellcheck="false" placeholder="One address or CIDR per line" />
                <small>These sources can reach all ports and bypass temporary bans. Explicit denies take precedence.</small>
              </label>
              <label class="field">Denied IP addresses and CIDRs
                <textarea v-model="deny" rows="4" spellcheck="false" placeholder="One address or CIDR per line" />
                <small>Deny rules match the IP that connects to this server. Use Cloudflare to block visitor IPs on proxied domains.</small>
              </label>
            </div>
            <label class="field">
              <span><input v-model="bruteForce" type="checkbox"> Ban sources for 15 minutes after repeated authentication failures</span>
              <small>Network bans apply to direct connections. Proxied panel sign-ins use the panel’s sign-in limits.</small>
            </label>
            <button type="submit" class="primary">Apply for 90 seconds</button>
          </fieldset>
        </form>
        <section class="admin-surface" aria-labelledby="firewall-bans">
          <h3 id="firewall-bans">Temporary bans</h3>
          <DataTable v-if="data.bans.length" label="Temporary bans">
            <thead role="rowgroup"><tr role="row">
              <th role="columnheader" scope="col">IP address</th><th role="columnheader" scope="col">Source</th>
              <th role="columnheader" scope="col">Expires</th><th role="columnheader" scope="col">Actions</th>
            </tr></thead>
            <tbody role="rowgroup">
              <tr v-for="ban in data.bans" :key="ban.ip" role="row">
                <th role="rowheader" scope="row" class="mono">{{ ban.ip }}</th>
                <td role="cell" data-label="Source">{{ sourceNames[ban.source] }}</td>
                <td role="cell" data-label="Expires">{{ expiry(ban.expires_at) }}</td>
                <td role="cell" data-label="Actions">
                  <button type="button" :disabled="locked || !!data.pending" :aria-label="`Unban ${ban.ip}`" @click="unban(ban.ip)">Unban</button>
                </td>
              </tr>
            </tbody>
          </DataTable>
          <EmptyState v-else title="No active bans." />
        </section>
      </template>
    </ResourceState>
  </section>
</template>
