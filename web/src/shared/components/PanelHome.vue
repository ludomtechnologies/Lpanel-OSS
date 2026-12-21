<script setup lang="ts">
import { t } from '../i18n'
import { useSessionStore } from '../session'

const session = useSessionStore()
</script>

<template>
  <p v-if="session.user">{{ t('signedInAsName', { name: session.user.name }) }}</p>
</template>
