<script setup lang="ts">
import AppShell from '../shared/components/AppShell.vue'
import { actions, groups } from './navigation'
import './styles.css'
</script>

<template>
  <div class="client-panel">
    <AppShell title="Lpanel Client Panel" :groups="groups" :actions="actions" />
  </div>
</template>
