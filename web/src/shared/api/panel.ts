import { t } from '../i18n'

import createClient from 'openapi-fetch'
import { inject, type InjectionKey } from 'vue'

import type { components, paths } from './schema'

type Schemas = components['schemas']
export type PanelUser = Schemas['UserView']
export type PanelRole = Exclude<PanelUser['role'], 'reseller'>
export type LoginData = Schemas['LoginRequest']
export type TwoFactorStep = Schemas['TwoFactorPendingResponse']['next_step']
export type Job = (Schemas['JobView'] | Schemas['ClientJobView']) & { packageOutput?: Schemas['PackageOutput'] }
type JobId = paths['/api/admin/jobs/{id}']['get']['parameters']['path']['id']
export const CSRF_HEADER = 'X-CSRF-Token'

export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly twoFactorStep?: TwoFactorStep) {
    super(message)
  }
}

export function responseTwoFactorStep(response: Response) {
  const step = response.headers.get('X-Panel-Two-Factor-Step')
  return response.status === 401 && (step === 'verify' || step === 'enroll') ? step : undefined
}

export function checkResponse({ response, error }: { response: Response; error?: unknown }) {
  if (response.ok) return

  const detail = error && typeof error === 'object'
    ? ('detail' in error ? error.detail : 'message' in error ? error.message : null)
    : null
  throw new ApiError(response.status, typeof detail === 'string' ? detail : '', responseTwoFactorStep(response))
}

export function responseData<T>(result: { response: Response; data?: T; error?: unknown }): T {
  checkResponse(result)
  if (result.data === undefined) throw new Error(t('expectedAResponseBody'))
  return result.data
}

export function apiErrorMessage(error: unknown, fallback: string) {
  return error instanceof ApiError && error.message ? error.message : fallback
}

export function createPanelClient(origin = window.location.origin) {
  const api = createClient<paths>({
    baseUrl: origin,
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
  })

  api.use({
    async onRequest({ request }) {
      if (['GET', 'HEAD', 'OPTIONS'].includes(request.method)) return
      // Session-bound writes carry the token from the session that loaded the form.
      if (request.headers.has(CSRF_HEADER)) return

      const { csrf_token: token } = responseData(await api.GET('/api/auth/csrf', { signal: request.signal }))
      if (typeof token !== 'string' || !token) throw new Error(t('expectedACsrfToken'))
      request.headers.set(CSRF_HEADER, token)
    },
  })

  return api
}

export function createPanelApi(role: PanelRole, origin = window.location.origin) {
  const api = createPanelClient(origin)

  return {
    role,
    client: api,
    async currentUser(signal?: AbortSignal) {
      const result = await api.GET(role === 'admin' ? '/api/admin/me' : '/api/auth/me', { signal })
      return { user: responseData(result), csrfToken: result.response.headers.get(CSRF_HEADER) }
    },
    async saveLocale(locale: PanelUser['locale'], token: string, signal: AbortSignal) {
      if (!token?.trim()) throw new Error(t('expectedACsrfToken'))
      return responseData(await api.PUT('/api/auth/me/locale', {
        body: { locale: locale ?? null }, headers: { [CSRF_HEADER]: token }, signal,
      }))
    },
    async login(body: LoginData) {
      const result = responseData(await api.POST('/api/auth/login', { body }))
      return 'user' in result ? result.user : result.next_step
    },
    async twoFactorStatus(signal?: AbortSignal) {
      return responseData(await api.GET('/api/auth/two-factor', { signal }))
    },
    async logout() {
      checkResponse(await api.POST('/api/auth/logout'))
    },
    async job(id: JobId, signal: AbortSignal) {
      const path = role === 'admin' ? '/api/admin/jobs/{id}' : '/api/client/jobs/{id}'
      const job: Job = {
        ...responseData(await api.GET(path, { params: { path: { id } }, cache: 'no-store', signal })),
        packageOutput: undefined,
      }
      if (role === 'admin' && ['php.manage', 'runtime.install', 'dns.configure'].includes(job.kind)) {
        try {
          const log = responseData(await api.GET('/api/admin/jobs/{id}/output', {
            params: { path: { id } }, cache: 'no-store', signal,
          }))
          if (Array.isArray(log.lines)) job.packageOutput = log
        } catch {
          // The job status remains available if package logs expire or the agent restarts.
        }
      }
      return job
    },
  }
}

export type PanelApi = ReturnType<typeof createPanelApi>
export const panelApiKey: InjectionKey<PanelApi> = Symbol('panelApi')

export function usePanelApi() {
  const api = inject(panelApiKey)
  if (!api) throw new Error(t('thePanelApiClientIsUnavailable'))
  return api
}
