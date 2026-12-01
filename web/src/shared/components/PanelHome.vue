<script setup lang="ts">
import { useSessionStore } from '../session'

const session = useSessionStore()
</script>

<template>
  <p v-if="session.user">Signed in as {{ session.user.name }}.</p>
</template>
