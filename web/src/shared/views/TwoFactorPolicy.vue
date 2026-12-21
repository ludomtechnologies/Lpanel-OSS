<script setup lang="ts">
import { t } from '../i18n'
import { ref, watch } from 'vue'
import { useRouter } from 'vue-router'

import { responseData, usePanelApi } from '../api/panel'
import Button from '../components/AppButton.vue'
import Card from '../components/PanelCard.vue'
import ResourceState from '../components/PanelResourceState.vue'
import { formatDate, panelDate, useAction, useResource } from '../resource'
import { useSessionStore } from '../session'
import { useToasts } from '../toasts'

const api = usePanelApi()
const toast = useToasts()
const router = useRouter()
const session = useSessionStore()
const { data, pending, error, refresh } = useResource(async (signal) =>
  responseData(await api.client.GET('/api/admin/two-factor/policy', { signal })),
t('couldNotLoadTwoFactorRequirements'))
const { busy, run } = useAction()
const admins = ref(false)
const clients = ref(false)
const graceDays = ref(7)
const password = ref('')
watch(data, (policy) => {
  if (!policy) return
  admins.value = Boolean(policy.admin_deadline)
  clients.value = Boolean(policy.client_deadline)
  graceDays.value = policy.grace_days ?? 7
})

function save() {
  void run(async (signal) => {
    try {
      data.value = responseData(await api.client.PUT('/api/admin/two-factor/policy', {
        body: { require_admins: admins.value, require_clients: clients.value, grace_days: graceDays.value, password: password.value },
        signal,
      }))
      if (signal.aborted) return
      toast.show(t('twoFactorRequirementsSaved'))
      const deadline = data.value.admin_deadline
      if (!session.user?.two_factor_enabled && deadline && panelDate(deadline).getTime() <= Date.now()) {
        await router.replace({ name: 'two-factor-enroll', query: { next: '/two-factor' } })
      }
    } finally {
      password.value = ''
    }
  }, t('couldNotSaveTwoFactorRequirements'))
}
</script>

<template>
  <Card aria-labelledby="policy-title">
    <h3 id="policy-title">{{ t('panelWideRequirements') }}</h3>
    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <form v-if="data" method="post" @submit.prevent="save">
        <label class="checkbox"><input id="require-admin-2fa" v-model="admins" type="checkbox"> {{ t('requireTwoFactorSignInForAdmins') }}</label>
        <p v-if="data.admin_deadline">{{ t('adminEnrollmentDeadlineFormatdate', { formatDate: formatDate(data.admin_deadline) }) }}</p>
        <label class="checkbox"><input id="require-client-2fa" v-model="clients" type="checkbox"> {{ t('requireTwoFactorSignInForClients') }}</label>
        <p v-if="data.client_deadline">{{ t('clientEnrollmentDeadlineFormatdate', { formatDate: formatDate(data.client_deadline) }) }}</p>
        <label class="field">{{ t('gracePeriodForNewlyEnabledRequirementsDays') }}
          <input id="two-factor-grace-period" v-model.number="graceDays" type="number" min="0" max="90" step="1" required>
        </label>
        <label class="field">{{ t('yourPassword') }}
          <input v-model="password" type="password" autocomplete="current-password" required maxlength="1024">
        </label>
        <Button variant="primary" type="submit" :loading="busy">{{ t('saveRequirements') }}</Button>
      </form>
    </ResourceState>
  </Card>
</template>
