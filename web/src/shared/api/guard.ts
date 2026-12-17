import type { InjectionKey } from 'vue'

import { checkResponse, responseData, usePanelApi, type PanelApi } from './panel'
import type { components } from './schema'

export const guardFindingsKey: InjectionKey<(hasFindings: boolean) => void> = Symbol('guard findings')

export type GuardAction = components['schemas']['GuardAction']['action']
export type GuardFinding = components['schemas']['GuardFinding']
export type GuardPolicy = components['schemas']['GuardPolicy']

export function createGuardApi({ role, client }: PanelApi) {
  const admin = role === 'admin'
  return {
    admin,
    async accounts(after: string | undefined, signal: AbortSignal) {
      const path = admin ? '/api/admin/guard/accounts' : '/api/client/guard/accounts'
      return responseData(await client.GET(path, { params: { query: { after } }, signal }))
    },
    async findings(id: string, before: string | undefined, signal: AbortSignal, quarantined = false) {
      const path = admin ? '/api/admin/guard/accounts/{id}/findings' : '/api/client/guard/accounts/{id}/findings'
      return responseData(await client.GET(path, { params: { path: { id }, query: { before, quarantined: admin && quarantined ? true : undefined } }, signal }))
    },
    async scan(id: string, signal: AbortSignal) {
      const path = admin ? '/api/admin/guard/accounts/{id}/scan' : '/api/client/guard/accounts/{id}/scan'
      return responseData(await client.POST(path, { params: { path: { id } }, signal }))
    },
    async act(id: string, body: components['schemas']['GuardAction'], signal: AbortSignal) {
      const path = admin ? '/api/admin/guard/accounts/{id}/actions' : '/api/client/guard/accounts/{id}/actions'
      checkResponse(await client.POST(path, { body, params: { path: { id } }, signal }))
    },
    async policy(signal: AbortSignal) {
      if (!admin) return null
      return responseData(await client.GET('/api/admin/guard/policy', { signal }))
    },
    async savePolicy(body: GuardPolicy, signal: AbortSignal) {
      return responseData(await client.PUT('/api/admin/guard/policy', { body, signal }))
    },
  }
}

export function useGuardApi() {
  return createGuardApi(usePanelApi())
}
