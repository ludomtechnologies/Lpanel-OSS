<script setup lang="ts">
import { t } from '../../shared/i18n'
import Card from '../../shared/components/PanelCard.vue'
import { ref, watch } from 'vue'
import { RouterLink } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'

const { verification } = defineProps<{ verification: boolean }>()
const api = usePanelApi()
const email = ref('')
const pending = ref(false)
const sent = ref(false)
const error = ref('')
let controller: globalThis.AbortController

watch(() => verification, (_, _previous, onCleanup) => {
  const current = new globalThis.AbortController()
  controller = current
  onCleanup(() => current.abort())
  email.value = ''
  error.value = ''
  pending.value = false
  sent.value = false
}, { immediate: true })

async function submit() {
  if (pending.value || sent.value || !email.value) return
  const { signal } = controller
  const path = verification ? '/api/auth/request-verification' : '/api/auth/forgot-password'
  pending.value = true
  error.value = ''
  try {
    checkResponse(await api.client.POST(path, { body: { email: email.value }, cache: 'no-store', signal }))
    if (!signal.aborted) sent.value = true
  } catch (failure) {
    if (signal.aborted) return
    error.value = failure instanceof ApiError && failure.status === 429
      ? t('tooManyEmailRequestsTryAgainLater')
      : t('couldNotRequestAnEmailPleaseTry')
  } finally {
    if (!signal.aborted) pending.value = false
  }
}
</script>

<template>
  <Card aria-labelledby="request-email-title">
    <h2 id="request-email-title">{{ verification ? t('requestAVerificationEmail') : t('forgotYourPassword') }}</h2>
    <p v-if="sent" role="status">
      {{ t('ifAnAccountIsEligibleWellSend', { value: verification ? t('aVerificationLink') : t('aPasswordResetLink') }) }}
    </p>
    <form v-else method="post" @submit.prevent="submit">
      <fieldset :disabled="pending">
        <label class="field">{{ t('emailAddress') }}
          <input v-model.trim="email" type="email" autocomplete="email" maxlength="254" required>
        </label>
        <p v-if="error" class="error" role="alert">{{ error }}</p>
        <button class="primary" type="submit">{{ pending ? t('sending') : t('sendEmail') }}</button>
      </fieldset>
    </form>
    <p><RouterLink :to="{ name: 'login' }" replace>{{ t('backToSignIn') }}</RouterLink></p>
  </Card>
</template>
