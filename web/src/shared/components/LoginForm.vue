<script setup lang="ts">
import { t } from '../i18n'
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { apiErrorMessage, usePanelApi } from '../api/panel'
import { loginDestination } from '../router'
import { useSessionStore } from '../session'
import { useToasts } from '../toasts'
import { validateLogin } from '../validation'
import Button from './AppButton.vue'
import Card from './PanelCard.vue'

defineProps<{ title: string; identifierLabel: string }>()

const api = usePanelApi()
const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const toast = useToasts()
const identifier = ref('')
const password = ref('')
const fieldErrors = ref<ReturnType<typeof validateLogin>>({})
const errorMessage = ref('')
const submitting = ref(false)

async function signIn() {
  if (submitting.value) return

  const data = { identifier: identifier.value.trim(), password: password.value }
  fieldErrors.value = validateLogin(data)
  errorMessage.value = ''
  if (fieldErrors.value.identifier || fieldErrors.value.password) return

  submitting.value = true
  try {
    const step = await session.signIn(api, data)
    password.value = ''
    await router.replace(step
      ? { name: `two-factor-${step}`, query: { next: route.query.next } }
      : loginDestination(router, route.query.next))
    if (session.user) toast.show(t('signedIn'))
  } catch (error) {
    errorMessage.value = apiErrorMessage(error, t('couldNotSignInPleaseTryAgain'))
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <Card class="login-card" aria-labelledby="login-title">
    <h2 id="login-title">{{ title }}</h2>
    <form method="post" novalidate @submit.prevent="signIn">
      <div class="field">
        <label for="login-identifier">{{ identifierLabel }}</label>
        <input
          id="login-identifier"
          v-model="identifier"
          autocomplete="username"
          autocapitalize="none"
          required
          :aria-invalid="fieldErrors.identifier ? true : undefined"
          :aria-describedby="fieldErrors.identifier ? 'identifier-error' : undefined"
        >
        <p v-if="fieldErrors.identifier" id="identifier-error" class="error" role="alert">
          {{ fieldErrors.identifier }}
        </p>
      </div>
      <div class="field">
        <label for="login-password">{{ t('password') }}</label>
        <input
          id="login-password"
          v-model="password"
          type="password"
          autocomplete="current-password"
          required
          :aria-invalid="fieldErrors.password ? true : undefined"
          :aria-describedby="fieldErrors.password ? 'password-error' : undefined"
        >
        <p v-if="fieldErrors.password" id="password-error" class="error" role="alert">
          {{ fieldErrors.password }}
        </p>
      </div>
      <p v-if="errorMessage || session.restoreError" class="error" role="alert">
        {{ errorMessage || session.restoreError }}
      </p>
      <Button variant="primary" type="submit" :loading="submitting">
        {{ submitting ? t('signingIn') : t('signIn') }}
      </Button>
    </form>
    <slot />
    <slot name="help" />
  </Card>
</template>
