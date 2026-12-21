<script setup lang="ts">
import { t } from '../../shared/i18n'
import Card from '../../shared/components/PanelCard.vue'
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import { ApiError, checkResponse, usePanelApi } from '../../shared/api/panel'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { MAX_PASSWORD_LENGTH } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const api = usePanelApi()
const session = useSessionStore()
const toast = useToasts()
const token = computed(() => /^#token=([a-f0-9]{64})$/.exec(route.hash)?.[1])
const password = ref('')
const confirmation = ref('')
const pending = ref(false)
const expired = ref(false)
const error = ref('')
let controller: globalThis.AbortController

watch(token, (_, _previous, onCleanup) => {
  const current = new globalThis.AbortController()
  controller = current
  onCleanup(() => current.abort())
  password.value = ''
  confirmation.value = ''
  pending.value = false
  expired.value = false
  error.value = ''
}, { immediate: true })

async function reset() {
  const value = token.value
  if (pending.value || expired.value || !value) return
  if (!password.value || [...password.value].length > MAX_PASSWORD_LENGTH) {
    error.value = t('enterAPasswordOfUpTo1')
    return
  }
  if (password.value !== confirmation.value) {
    error.value = t('enterTheSamePasswordInBothFields')
    return
  }
  const { signal } = controller
  pending.value = true
  error.value = ''
  try {
    checkResponse(await api.client.POST('/api/auth/reset-password', {
      body: { token: value, password: password.value }, cache: 'no-store', signal,
    }))
    if (signal.aborted) return
    password.value = ''
    confirmation.value = ''
    if (session.user) {
      session.user = null
      await session.restore(api, signal)
    }
    if (signal.aborted) return
    await router.replace({ name: 'login' })
    toast.show(t('passwordResetSignInWithYourNew'))
  } catch (failure) {
    if (signal.aborted) return
    expired.value = failure instanceof ApiError && failure.status === 400
    if (expired.value) {
      password.value = ''
      confirmation.value = ''
      error.value = t('thisPasswordResetLinkHasExpiredOr')
    } else {
      error.value = t('couldNotResetYourPasswordPleaseTry')
    }
  } finally {
    if (!signal.aborted) pending.value = false
  }
}
</script>

<template>
  <Card aria-labelledby="reset-password-title">
    <h2 id="reset-password-title">{{ t('resetYourPassword') }}</h2>
    <form v-if="token && !expired" method="post" @submit.prevent="reset">
      <fieldset :disabled="pending">
        <label class="field">{{ t('newPassword') }}
          <input v-model="password" type="password" autocomplete="new-password" required>
        </label>
        <label class="field">{{ t('confirmNewPassword') }}
          <input v-model="confirmation" type="password" autocomplete="new-password" required>
        </label>
        <button class="primary" type="submit">{{ pending ? t('resetting') : t('resetPassword') }}</button>
      </fieldset>
    </form>
    <p v-else-if="!error" role="alert">{{ t('openThePasswordResetLinkFromYour') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="!token || expired">
      <RouterLink :to="{ name: 'forgot-password' }" replace>{{ t('requestAPasswordResetEmail') }}</RouterLink>
    </p>
    <p><RouterLink :to="{ name: 'login' }" replace>{{ t('backToSignIn') }}</RouterLink></p>
  </Card>
</template>
