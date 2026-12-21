<script setup lang="ts">
import { t } from '../../shared/i18n'
import { ref } from 'vue'
import { ApiError } from '../../shared/api/panel'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useAction, useResource } from '../../shared/resource'
import { useClientApi, type ClientDatabase } from '../api'

const { database } = defineProps<{ database: ClientDatabase }>()
defineEmits<{ close: [] }>()
const api = useClientApi()
const { data, pending, error, refresh } = useResource(
  (signal) => api.remoteMysql(database.id, signal),
  t('couldNotLoadRemoteMysqlAccess'),
)
const { busy, run } = useAction()
const source = ref('')

function save(address: string, add: boolean) {
  const current = data.value
  if (!current || pending.value) return
  void run(async (signal) => {
    try {
      const updated = await api.saveRemoteMysql(database.id, {
        source: address, add, expected_revision: current.revision,
      }, signal)
      if (!signal.aborted) {
        data.value = updated
        if (add) source.value = ''
      }
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) await refresh()
      throw failure
    }
  }, t('couldNotSaveRemoteMysqlSources'))
}

function downloadCertificate() {
  if (!data.value?.certificate) return
  const file = new globalThis.Blob([data.value.certificate], { type: 'application/x-pem-file' })
  const url = globalThis.URL.createObjectURL(file)
  const link = globalThis.document.createElement('a')
  link.href = url
  link.download = 'mariadb-server.pem'
  link.click()
  globalThis.setTimeout(() => globalThis.URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <section class="client-surface client-form" aria-labelledby="remote-mysql-title">
    <h3 id="remote-mysql-title">{{ t('remoteAccessForName', { name: database.name }) }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <template v-if="data">
        <p v-if="!data.enabled">{{ t('remoteMysqlAccessIsDisabledOnThis') }}</p>
        <p v-else-if="!data.limit">{{ t('yourPlanDoesNotAllowNewRemote') }}</p>
        <p v-else>{{ t('usedOfLimitSourceRulesAreIn', { used: data.used, limit: data.limit }) }}</p>
        <p v-if="data.host">
          {{ t('connectTo') }} <code>{{ data.host }}</code> {{ t('onPort') }} <code>3306</code> {{ t('as') }}
          <code>{{ database.db_user }}</code> {{ t('withYourDatabasePasswordRequireTlsAnd') }}
        </p>
        <button v-if="data.certificate" type="button" @click="downloadCertificate">{{ t('downloadTlsCertificate') }}</button>
        <ul v-if="data.sources.length">
          <li v-for="address in data.sources" :key="address" class="actions">
            <code>{{ address }}</code>
            <button type="button" :aria-label="t('removeAddress', { address })" :disabled="busy"
              @click="save(address, false)">{{ t('remove') }}</button>
          </li>
        </ul>
        <p v-else>{{ t('noRemoteSourcesAreAllowedForThis') }}</p>
        <form v-if="data.can_add" @submit.prevent="save(source, true)">
          <label class="field">{{ t('sourceIpOrIpv4Cidr') }}
            <input v-model.trim="source" required maxlength="49"
              :placeholder="t('ipOrCidrExample', { address: '198.51.100.24', cidr: '198.51.100.0/24' })"
              :disabled="busy" spellcheck="false">
          </label>
          <button class="primary" type="submit" :disabled="busy || !source">{{ t('addSource') }}</button>
        </form>
      </template>
    </ResourceState>
    <button type="button" :disabled="busy" @click="$emit('close')">{{ t('closeRemoteAccess') }}</button>
  </section>
</template>
