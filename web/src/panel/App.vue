<script setup lang="ts">
import { computed } from 'vue'

import AppShell from '../shared/components/AppShell.vue'
import { useSessionStore } from '../shared/session'
import { actions, groups, resellerGroups } from './navigation'
import './styles.css'

const session = useSessionStore()
const reseller = computed(() => session.user?.role === 'reseller')
</script>

<template>
  <div class="client-panel">
    <AppShell :title="reseller ? 'Lpanel Reseller Panel' : 'Lpanel Client Panel'" :groups="reseller ? resellerGroups : groups" :actions="reseller ? [] : actions" />
  </div>
</template>
