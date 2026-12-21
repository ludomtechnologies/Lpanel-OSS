<script setup lang="ts">
import { t } from '../i18n'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { apiErrorMessage, checkResponse, usePanelApi } from '../api/panel'
import Button from '../components/AppButton.vue'
import PageHeader from '../components/PageHeader.vue'
import Card from '../components/PanelCard.vue'
import { useAction } from '../resource'
import { loginDestination } from '../router'
import { useSessionStore } from '../session'

const api = usePanelApi()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const code = ref('')
const rememberDevice = ref(false)
const error = ref('')
const { busy, run } = useAction()

function verify() {
  void run(async (signal) => {
    error.value = ''
    try {
      checkResponse(await api.client.POST('/api/auth/two-factor/verify', {
        body: { code: code.value.trim(), remember_device: rememberDevice.value },
        signal,
      }))
      if (!signal.aborted) await router.replace(loginDestination(router, route.query.next))
    } catch (failure) {
      error.value = apiErrorMessage(failure, t('couldNotVerifyTheCodePleaseTry'))
      code.value = ''
    }
  }, t('couldNotVerifyTheCode'))
}

function cancel() {
  void run(async () => {
    await session.signOut(api)
    await router.replace({ name: 'login', query: { next: route.query.next } })
  }, t('couldNotCancelSignIn'))
}
</script>

<template>
  <Card class="login-card" aria-labelledby="verify-title">
    <PageHeader :title="t('verifyYourSignIn')" heading-id="verify-title" />
    <form method="post" @submit.prevent="verify">
      <label class="field">{{ t('authenticatorOrRecoveryCode') }}
        <input v-model="code" autocomplete="one-time-code" autocapitalize="none" spellcheck="false" maxlength="64" required>
      </label>
      <label class="checkbox"><input v-model="rememberDevice" type="checkbox"> {{ t('rememberThisBrowserFor30Days') }}</label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <div class="actions">
        <Button variant="primary" type="submit" :loading="busy">{{ t('verify') }}</Button>
        <Button type="button" :disabled="busy" @click="cancel">{{ t('backToSignIn') }}</Button>
      </div>
    </form>
  </Card>
</template>
