<script setup lang="ts">
import ErrorState from './ErrorState.vue'
import Skeleton from './SkeletonLoader.vue'

defineProps<{ pending: boolean; error: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <ErrorState v-if="error" :message="error" @retry="$emit('retry')" />
  <Skeleton v-else-if="pending" />
  <slot v-else />
</template>
