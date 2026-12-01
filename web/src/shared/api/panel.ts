import createClient from 'openapi-fetch'
import { inject, type InjectionKey } from 'vue'

import type { components, paths } from './schema'

type Schemas = components['schemas']
export type PanelUser = Schemas['UserView']
export type PanelRole = PanelUser['role']
export type LoginData = Schemas['LoginRequest']
export type Job = Schemas['JobView']
export type Updates = Schemas['Updates']
type JobId = paths['/api/admin/jobs/{id}']['get']['parameters']['path']['id']

export class ApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

function checkResponse({ response, error }: { response: Response; error?: unknown }) {
  if (response.ok) return

  const detail = error && typeof error === 'object' && 'detail' in error ? error.detail : null
  throw new ApiError(response.status, typeof detail === 'string' ? detail : '')
}

function responseData<T>(result: { response: Response; data?: T; error?: unknown }): T {
  checkResponse(result)
  if (result.data === undefined) throw new Error('Expected a response body.')
  return result.data
}

export function apiErrorMessage(error: unknown, fallback: string) {
  return error instanceof ApiError && error.message ? error.message : fallback
}

export function createPanelApi(role: PanelRole, origin = window.location.origin) {
  const api = createClient<paths>({
    baseUrl: origin,
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
  })

  api.use({
    async onRequest({ request }) {
      if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) return

      const { csrf_token: token } = responseData(await api.GET('/api/auth/csrf', { signal: request.signal }))
      if (typeof token !== 'string' || !token) throw new Error('Expected a CSRF token.')
      request.headers.set('X-CSRF-Token', token)
    },
  })

  return {
    role,
    async currentUser() {
      return responseData(await api.GET(role === 'admin' ? '/api/admin/me' : '/api/client/me'))
    },
    async login(body: LoginData) {
      return responseData(await api.POST('/api/auth/login', { body })).user
    },
    async logout() {
      checkResponse(await api.POST('/api/auth/logout'))
    },
    async job(id: JobId, signal: AbortSignal) {
      const path = role === 'admin' ? '/api/admin/jobs/{id}' : '/api/client/jobs/{id}'
      return responseData(await api.GET(path, { params: { path: { id } }, signal }))
    },
    async updates(signal: AbortSignal) {
      return responseData(await api.GET('/api/admin/updates', { cache: 'no-store', signal }))
    },
    async checkUpdate(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/updates/check', { signal }))
    },
    async applyUpdate(signal: AbortSignal) {
      return responseData(await api.POST('/api/admin/updates/apply', { signal }))
    },
  }
}

export type PanelApi = ReturnType<typeof createPanelApi>
export const panelApiKey: InjectionKey<PanelApi> = Symbol('panelApi')

export function usePanelApi() {
  const api = inject(panelApiKey)
  if (!api) throw new Error('The panel API client is unavailable.')
  return api
}
