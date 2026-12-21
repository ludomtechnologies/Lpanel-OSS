<script setup lang="ts">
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
  TXT: 'v=spf1 mx -all',
  SRV: '10 5 5060 sip.example.net.',
  CAA: '0 issue letsencrypt.org',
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
      <legend class="sr-only">DNS records</legend>
      <p>Use @ for the zone name or enter a relative name such as www. Use the same TTL for records with the same name and type.</p>
      <div class="data-table form-scroll-area" role="region" aria-label="Editable DNS records" tabindex="0">
        <table role="table" aria-label="Editable DNS records">
          <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Name</th><th role="columnheader" scope="col">Type</th><th role="columnheader" scope="col">TTL (seconds)</th><th role="columnheader" scope="col">Value</th><th role="columnheader" scope="col">Actions</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="(record, index) in draft" :key="index">
              <td role="cell" data-label="Name"><input v-model="record.name" :aria-label="`Record ${index + 1} name`" maxlength="253" placeholder="@" required /></td>
              <td role="cell" data-label="Type">
                <select v-model="record.type" :aria-label="`Record ${index + 1} type`">
                  <option v-for="type in types" :key="type" :value="type">{{ type }}</option>
                </select>
              </td>
              <td role="cell" data-label="TTL (seconds)"><input v-model.number="record.ttl" :aria-label="`Record ${index + 1} TTL`" type="number" min="60" max="86400" required /></td>
              <td role="cell" data-label="Value"><input v-model="record.value" :aria-label="`Record ${index + 1} value`" :placeholder="examples[record.type]" maxlength="1020" :required="record.type !== 'TXT'" /></td>
              <td role="cell" data-label="Actions"><button type="button" :aria-label="`Remove record ${index + 1}`" @click="draft.splice(index, 1)">Remove</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="actions dns-actions form-action-bar">
        <button type="button" :disabled="draft.length >= limit" @click="add">Add record</button>
        <button class="primary" type="submit">{{ buttonLabel }}</button>
        <span>{{ draft.length }} of {{ limit }} records</span>
      </div>
    </fieldset>
  </form>
  <div v-else class="data-table" role="region" aria-label="DNS records" tabindex="0">
    <table role="table" aria-label="DNS records">
      <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">Name</th><th role="columnheader" scope="col">Type</th><th role="columnheader" scope="col">TTL (seconds)</th><th role="columnheader" scope="col">Value</th></tr></thead>
      <tbody role="rowgroup">
        <tr role="row" v-for="(record, index) in records" :key="index">
          <td role="cell" data-label="Name">{{ record.name }}</td><td role="cell" data-label="Type">{{ record.type }}</td><td role="cell" data-label="TTL (seconds)">{{ record.ttl }}</td><td role="cell" data-label="Value" class="dns-value">{{ record.value }}</td>
        </tr>
      </tbody>
    </table>
    <p v-if="!records.length">This zone has no editable records.</p>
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
