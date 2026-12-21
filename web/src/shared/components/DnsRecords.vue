<script setup lang="ts">
import { t } from '../i18n'
import { ref, watch } from 'vue'

import type { components } from '../api/schema'

type Record = components['schemas']['DnsRecord']
const props = defineProps<{
  records: Record[]
  limit: number
  editable: boolean
  busy: boolean
  buttonLabel: string
}>()
const emit = defineEmits<{ save: [records: Record[]] }>()
const types = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'] as const
const examples = {
  A: '192.0.2.1',
  AAAA: '2001:db8::1',
  CNAME: 'www.example.net.',
  MX: '10 mail.example.net.',
  get TXT() { return t('vSpf1MxAll') },
  get SRV() { return t('value1055060SipExampleNet') },
  get CAA() { return t('value0IssueLetsencryptOrg') },
}
const draft = ref<Record[]>([])
watch(() => props.records, (records) => { draft.value = records.map((record) => ({ ...record })) }, { immediate: true })

function add() {
  if (!props.busy && draft.value.length < props.limit) {
    draft.value.push({ name: '', type: 'A', ttl: 300, value: '' })
  }
}

function save() {
  if (!props.busy) emit('save', draft.value.map((record) => ({ ...record })))
}
</script>

<template>
  <form v-if="editable" @submit.prevent="save">
    <fieldset :disabled="busy" class="dns-fields">
      <legend class="sr-only">{{ t('dnsRecords') }}</legend>
      <p>{{ t('useForTheZoneNameOrEnter') }}</p>
      <div class="data-table form-scroll-area" role="region" :aria-label="t('editableDnsRecords')" tabindex="0">
        <table role="table" :aria-label="t('editableDnsRecords')">
          <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('name') }}</th><th role="columnheader" scope="col">{{ t('type') }}</th><th role="columnheader" scope="col">{{ t('ttlSeconds') }}</th><th role="columnheader" scope="col">{{ t('value') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="(record, index) in draft" :key="index">
              <td role="cell" :data-label="t('name')"><input v-model="record.name" :aria-label="t('recordValueName', { value: index + 1 })" maxlength="253" placeholder="@" required /></td>
              <td role="cell" :data-label="t('type')">
                <select v-model="record.type" :aria-label="t('recordValueType', { value: index + 1 })">
                  <option v-for="type in types" :key="type" :value="type">{{ type }}</option>
                </select>
              </td>
              <td role="cell" :data-label="t('ttlSeconds')"><input v-model.number="record.ttl" :aria-label="t('recordValueTtl', { value: index + 1 })" type="number" min="60" max="86400" required /></td>
              <td role="cell" :data-label="t('value')"><input v-model="record.value" :aria-label="t('recordValueValue', { value: index + 1 })" :placeholder="examples[record.type]" maxlength="1020" :required="record.type !== 'TXT'" /></td>
              <td role="cell" :data-label="t('actions')"><button type="button" :aria-label="t('removeRecordValue', { value: index + 1 })" @click="draft.splice(index, 1)">{{ t('remove') }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="actions dns-actions form-action-bar">
        <button type="button" :disabled="draft.length >= limit" @click="add">{{ t('addRecord') }}</button>
        <button class="primary" type="submit">{{ buttonLabel }}</button>
        <span>{{ t('lengthOfLimitRecords', { length: draft.length, limit }) }}</span>
      </div>
    </fieldset>
  </form>
  <div v-else class="data-table" role="region" :aria-label="t('dnsRecords')" tabindex="0">
    <table role="table" :aria-label="t('dnsRecords')">
      <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('name') }}</th><th role="columnheader" scope="col">{{ t('type') }}</th><th role="columnheader" scope="col">{{ t('ttlSeconds') }}</th><th role="columnheader" scope="col">{{ t('value') }}</th></tr></thead>
      <tbody role="rowgroup">
        <tr role="row" v-for="(record, index) in records" :key="index">
          <td role="cell" :data-label="t('name')">{{ record.name }}</td><td role="cell" :data-label="t('type')">{{ record.type }}</td><td role="cell" :data-label="t('ttlSeconds')">{{ record.ttl }}</td><td role="cell" :data-label="t('value')" class="dns-value">{{ record.value }}</td>
        </tr>
      </tbody>
    </table>
    <p v-if="!records.length">{{ t('thisZoneHasNoEditableRecords') }}</p>
  </div>
</template>

<style scoped>
.dns-fields { border: 0; padding: 0; margin: 0; min-width: 0; }
.dns-fields input { min-width: 7rem; width: 100%; }
.dns-actions { margin-top: 1rem; }
.dns-value { overflow-wrap: anywhere; white-space: pre-wrap; }
@media (max-width: 800px) {
  .dns-fields :is(input, select) { min-width: 0; width: 100%; }
}
</style>
