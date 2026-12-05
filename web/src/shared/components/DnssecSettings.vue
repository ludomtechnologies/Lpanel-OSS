<script setup lang="ts">
import { computed, ref, watch } from 'vue'

import type { components } from '../api/schema'

type Schemas = components['schemas']
const props = defineProps<{
  zone: Schemas['DnsZoneView']
  admin: boolean
  published: boolean
  busy: boolean
}>()
const emit = defineEmits<{ change: [request: Schemas['DnssecEnable'] | Schemas['DnssecDisable']] }>()
const confirming = ref(false)
const previousTtl = ref<number | ''>('')
const canEnable = computed(() =>
  props.admin && props.zone.dnssec.available && props.published && !props.zone.dnssec.enabled
  && props.zone.status !== 'withdrawing' && props.zone.status !== 'withdrawn',
)
const visible = computed(() => props.zone.dnssec.available || props.zone.dnssec.enabled || props.zone.dnssec.disable_at)

watch(() => props.zone.revision, () => {
  confirming.value = false
  previousTtl.value = ''
})

function date(seconds: number) {
  return new Date(seconds * 1000).toLocaleString()
}

function disable() {
  if (!props.busy && typeof previousTtl.value === 'number') {
    emit('change', { action: 'disable', revision: props.zone.revision, previous_ds_ttl: previousTtl.value })
  }
}
</script>

<template>
  <section v-if="visible" aria-labelledby="dnssec-title" class="dnssec-settings">
    <h4 id="dnssec-title">DNSSEC</h4>
    <p v-if="zone.dnssec.disable_at">Signing continues until at least {{ date(zone.dnssec.disable_at) }}.</p>
    <template v-else-if="zone.dnssec.ds">
      <p v-if="zone.status === 'withdrawing'">Remove this DS record at your registrar before withdrawing the zone.</p>
      <p v-else>Publish this DS record at your registrar after checking the public nameservers.</p>
      <pre class="dnssec-ds"><code>{{ zone.dnssec.ds }}</code></pre>
      <p v-if="zone.dnssec.next_rollover_at">Next signing-key rollover step {{ date(zone.dnssec.next_rollover_at) }}</p>
    </template>
    <p v-else-if="zone.status === 'withdrawing' && zone.dnssec.enabled">Confirm removal of any parent DS record before withdrawing this zone.</p>
    <p v-else-if="zone.dnssec.ds_available_at">The DS record will be available after {{ date(zone.dnssec.ds_available_at) }}.</p>
    <p v-else-if="zone.dnssec.enabled">Waiting for verified DNSSEC publication.</p>
    <p v-else>DNSSEC is disabled for this zone.</p>
    <p v-if="zone.dnssec.failed" role="status">DNS publication failed and will retry.</p>
    <div v-if="canEnable || (admin && zone.dnssec.enabled && !confirming)" class="actions">
      <button v-if="canEnable" type="button" :disabled="busy" @click="emit('change', { action: 'enable', revision: zone.revision })">
        {{ zone.dnssec.disable_at ? 'Keep signing' : 'Enable DNSSEC' }}
      </button>
      <button v-if="admin && zone.dnssec.enabled && !confirming" type="button" :disabled="busy" @click="confirming = true">Disable DNSSEC</button>
    </div>
    <form v-if="admin && zone.dnssec.enabled && confirming" @submit.prevent="disable">
      <p>Remove the DS record at the registrar and verify the parent zone no longer serves it. Enter 0 if a DS record was never published.</p>
      <label class="field">
        Previous DS TTL (seconds)
        <input v-model.number="previousTtl" type="number" min="0" max="2147483647" step="1" required :disabled="busy">
      </label>
      <div class="actions">
        <button type="submit" :disabled="busy">Confirm DS removal</button>
        <button type="button" :disabled="busy" @click="confirming = false">Cancel</button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.dnssec-settings { margin-block: 1rem; }
.dnssec-ds { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
