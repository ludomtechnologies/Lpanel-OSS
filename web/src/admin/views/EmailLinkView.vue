<script setup lang="ts">
import { t } from '../../shared/i18n'
import Card from '../../shared/components/PanelCard.vue'
import { computed, onScopeDispose, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import { ApiError, apiErrorMessage, checkResponse, usePanelApi } from '../../shared/api/panel'
import { useSessionStore } from '../../shared/session'
import { useToasts } from '../../shared/toasts'
import { MAX_PASSWORD_LENGTH } from '../../shared/validation'

const route = useRoute()
const router = useRouter()
const { client } = usePanelApi()
const session = useSessionStore()
const toast = useToasts()
const requesting = computed(() => route.name === 'forgot-password')
const resetting = computed(() => route.name === 'reset-password')
const title = computed(() => requesting.value ? t('requestAPasswordReset') : resetting.value ? t('resetYourPassword') : t('verifyYourEmail'))
const token = computed(() => /^#token=([a-f0-9]{64})$/.exec(route.hash)?.[1])
const email = ref('')
const password = ref('')
const pending = ref(false)
const sent = ref(false)
const error = ref('')
let request: InstanceType<typeof globalThis.AbortController> | undefined

watch(() => route.fullPath, () => {
  request?.abort()
  pending.value = false
  sent.value = false
  error.value = ''
  email.value = ''
  password.value = ''
})
onScopeDispose(() => request?.abort())

async function submit() {
  if (pending.value) return
  const proof = token.value
  if (!requesting.value && !proof) return
  if (resetting.value && (!password.value || [...password.value].length > MAX_PASSWORD_LENGTH)) {
    error.value = t('enterAPasswordOfUpTo1')
    return
  }

  request = new globalThis.AbortController()
  const { signal } = request
  error.value = ''
  pending.value = true
  try {
    if (requesting.value) {
      checkResponse(await client.POST('/api/auth/forgot-password', {
        body: { email: email.value }, cache: 'no-store', signal,
      }))
      if (!signal.aborted) sent.value = true
      return
    }
    if (!proof) return
    const reset = resetting.value
    if (reset) {
      checkResponse(await client.POST('/api/auth/reset-password', {
        body: { token: proof, password: password.value }, cache: 'no-store', signal,
      }))
      session.user = null
    } else {
      checkResponse(await client.POST('/api/auth/verify-email', {
        body: { token: proof }, cache: 'no-store', signal,
      }))
    }
    if (signal.aborted) return
    password.value = ''
    await router.replace({ name: 'login' })
    toast.show(reset ? t('passwordResetYouCanNowSignIn') : t('emailVerified'))
  } catch (failure) {
    if (signal.aborted) return
    error.value = !requesting.value && failure instanceof ApiError && failure.status === 400
      ? t('thisEmailLinkHasExpiredOrAlready')
      : apiErrorMessage(failure, t('couldNotCompleteYourRequestPleaseTry'))
  } finally {
    if (!signal.aborted) pending.value = false
  }
}
</script>

<template>
  <Card aria-labelledby="email-link-title">
    <h2 id="email-link-title">{{ title }}</h2>
    <p v-if="sent" role="status">{{ t('ifTheAddressBelongsToAnAdministrator') }}</p>
    <form v-else-if="requesting || token" method="post" @submit.prevent="submit">
      <label v-if="requesting" class="field">{{ t('administratorEmail') }}
        <input v-model.trim="email" type="email" autocomplete="email" maxlength="254" :disabled="pending" required>
      </label>
      <label v-else-if="resetting" class="field">{{ t('newPassword') }}
        <input v-model="password" type="password" autocomplete="new-password" :disabled="pending" required>
      </label>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <button class="primary" type="submit" :disabled="pending">
        {{ pending ? t('submitting') : requesting ? t('sendResetLink') : resetting ? t('resetPassword') : t('verifyEmail') }}
      </button>
    </form>
    <p v-else role="alert">{{ t('openTheLinkFromYourEmailTo') }}</p>
    <p v-if="resetting"><RouterLink :to="{ name: 'forgot-password' }" replace>{{ t('requestANewResetLink') }}</RouterLink></p>
    <p><RouterLink :to="{ name: 'login' }" replace>{{ t('backToSignIn') }}</RouterLink></p>
  </Card>
</template>
