<script setup lang="ts">
import { formatDate } from '../format'
import { t } from '../i18n'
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
  return formatDate(seconds * 1000)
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
    <p v-if="zone.dnssec.disable_at">{{ t('signingContinuesUntilAtLeastDate', { date: date(zone.dnssec.disable_at) }) }}</p>
    <template v-else-if="zone.dnssec.ds">
      <p v-if="zone.status === 'withdrawing'">{{ t('removeThisDsRecordAtYourRegistrar') }}</p>
      <p v-else>{{ t('publishThisDsRecordAtYourRegistrar') }}</p>
      <pre class="dnssec-ds"><code>{{ zone.dnssec.ds }}</code></pre>
      <p v-if="zone.dnssec.next_rollover_at">{{ t('nextSigningKeyRolloverStepDate', { date: date(zone.dnssec.next_rollover_at) }) }}</p>
    </template>
    <p v-else-if="zone.status === 'withdrawing' && zone.dnssec.enabled">{{ t('confirmRemovalOfAnyParentDsRecord') }}</p>
    <p v-else-if="zone.dnssec.ds_available_at">{{ t('theDsRecordWillBeAvailableAfter', { date: date(zone.dnssec.ds_available_at) }) }}</p>
    <p v-else-if="zone.dnssec.enabled">{{ t('waitingForVerifiedDnssecPublication') }}</p>
    <p v-else>{{ t('dnssecIsDisabledForThisZone') }}</p>
    <p v-if="zone.dnssec.failed" role="status">{{ t('dnsPublicationFailedAndWillRetry') }}</p>
    <div v-if="canEnable || (admin && zone.dnssec.enabled && !confirming)" class="actions">
      <button v-if="canEnable" type="button" :disabled="busy" @click="emit('change', { action: 'enable', revision: zone.revision })">
        {{ zone.dnssec.disable_at ? t('keepSigning') : t('enableDnssec') }}
      </button>
      <button v-if="admin && zone.dnssec.enabled && !confirming" type="button" :disabled="busy" @click="confirming = true">{{ t('disableDnssec') }}</button>
    </div>
    <form v-if="admin && zone.dnssec.enabled && confirming" @submit.prevent="disable">
      <p>{{ t('removeTheDsRecordAtTheRegistrar') }}</p>
      <label class="field">
        {{ t('previousDsTtlSeconds') }}
        <input v-model.number="previousTtl" type="number" min="0" max="2147483647" step="1" required :disabled="busy">
      </label>
      <div class="actions">
        <button type="submit" :disabled="busy">{{ t('confirmDsRemoval') }}</button>
        <button type="button" :disabled="busy" @click="confirming = false">{{ t('cancel') }}</button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.dnssec-settings { margin-block: 1rem; }
.dnssec-ds { white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
