import { computed, inject, ref, type InjectionKey } from 'vue'

import { useAdminApi } from './api'
import { useResource } from './resource'

export function useAttentionResources(authenticated: () => boolean = () => true) {
  const api = useAdminApi()
  const orders = useResource(
    (signal) => authenticated() ? api.orders(undefined, signal) : Promise.resolve(null),
    'Could not load orders.',
  )
  const jobs = useResource(
    (signal) => authenticated() ? api.jobs(undefined, signal) : Promise.resolve(null),
    'Could not load jobs.',
  )
  const updates = useResource(
    (signal) => authenticated() ? api.updates(signal) : Promise.resolve(null),
    'Could not load update status.',
  )
  const pending = computed(() => orders.data.value?.items.filter(({ status }) => status === 'pending').length)
  const failed = computed(() => jobs.data.value?.items.filter(({ status }) => status === 'failed').length)
  const updateAvailable = computed(() => updates.data.value?.status?.state === 'available')
  const guardFindings = ref(false)

  function refresh() {
    void orders.refresh()
    void jobs.refresh()
    void updates.refresh()
  }

  return { orders, jobs, updates, pending, failed, updateAvailable, guardFindings, refresh }
}

export const attentionKey: InjectionKey<ReturnType<typeof useAttentionResources>> = Symbol('admin attention')

export function useAttention() {
  return inject(attentionKey, useAttentionResources, true)
}
