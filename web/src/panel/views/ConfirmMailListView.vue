<script setup lang="ts">
import { t } from '../../shared/i18n'
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { checkResponse, usePanelApi } from '../../shared/api/panel'
import Card from '../../shared/components/PanelCard.vue'
import { useAction } from '../../shared/resource'

const route = useRoute()
const router = useRouter()
const api = usePanelApi()
const token = computed(() => /^#token=([a-f0-9]{64})$/.exec(route.hash)?.[1])
const confirmed = ref(false)
const action = useAction()

function confirm() {
  const value = token.value
  if (!value) return
  void action.run(async (signal) => {
    checkResponse(await api.client.POST('/api/auth/confirm-mail-list', {
      body: { token: value }, cache: 'no-store', signal,
    }))
    if (!signal.aborted) {
      confirmed.value = true
      await router.replace({ name: 'confirm-mail-list' })
    }
  }, t('couldNotConfirmThisSubscription'))
}
</script>

<template>
  <Card aria-labelledby="list-confirm-title">
    <h2 id="list-confirm-title">{{ t('confirmMailingListSubscription') }}</h2>
    <p v-if="confirmed" role="status">{{ t('yourSubscriptionIsConfirmed') }}</p>
    <button v-else-if="token" type="button" class="primary" :disabled="action.busy.value" @click="confirm">
      {{ t('confirmSubscription') }}
    </button>
    <p v-else>{{ t('openTheLinkFromYourInvitationEmail') }}</p>
  </Card>
</template>
