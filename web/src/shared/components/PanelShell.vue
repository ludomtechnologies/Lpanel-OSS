<script setup lang="ts">
import { ref } from 'vue'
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
const submitting = ref(false)

async function signOut() {
  submitting.value = true
  try {
    await session.signOut(api)
    await router.replace({ name: 'login' })
    toast.show('Signed out.')
  } catch (error) {
    toast.show(apiErrorMessage(error, 'Could not sign out. Please try again.'), 'error')
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <PageLayout :title="title">
    <template v-if="session.user" #actions>
      <nav aria-label="Panel" class="actions">
        <RouterLink :to="{ name: 'home' }">Home</RouterLink>
        <button type="button" :disabled="submitting" @click="signOut">Sign out</button>
      </nav>
    </template>
    <RouterView />
    <ToastRegion />
  </PageLayout>
</template>
