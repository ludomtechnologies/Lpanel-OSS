<script setup lang="ts">
import { RouterLink, RouterView, useRouter } from 'vue-router'

import { apiErrorMessage, usePanelApi } from '../api/panel'
import { useSessionStore } from '../session'
import { useToasts } from '../toasts'
import PageLayout from './PageLayout.vue'
import ToastRegion from './ToastRegion.vue'

defineProps<{ title: string }>()

const api = usePanelApi()
const router = useRouter()
const session = useSessionStore()
const toast = useToasts()

async function signOut() {
  if (session.signingOut || session.signOutBlocked) return
  session.signingOut = true
  try {
    await session.signOut(api)
    await router.replace({ name: 'login' })
    toast.show('Signed out.')
  } catch (error) {
    toast.show(apiErrorMessage(error, 'Could not sign out. Please try again.'), 'error')
  } finally {
    session.signingOut = false
  }
}
</script>

<template>
  <PageLayout :title="title">
    <template v-if="session.user" #actions>
      <nav aria-label="Panel" class="actions">
        <slot name="navigation"><RouterLink :to="{ name: 'home' }">Home</RouterLink></slot>
        <button type="button" :disabled="session.signingOut || session.signOutBlocked" @click="signOut">Sign out</button>
      </nav>
    </template>
    <slot name="banner" />
    <RouterView />
    <ToastRegion />
  </PageLayout>
</template>
