import { t } from '../shared/i18n'

import createClient from 'openapi-fetch'
import { inject, type InjectionKey } from 'vue'

import { CSRF_HEADER, checkResponse, responseData } from '../shared/api/panel'
import type { components, paths } from '../shared/api/schema'
import { sameOriginLogo } from '../shared/branding'

export type PublicPlan = components['schemas']['PublicPlanDetailView']
export type PublicSite = components['schemas']['PublicSiteView']
type SignupRequest = components['schemas']['SignupRequest']
type PublicPaths = Pick<paths, Extract<keyof paths, `/api/public/${string}`>>

function safeUrl(value: string | null, base?: string) {
  if (!value) return null
  try {
    const url = new URL(value, base)
    if (url.username || url.password) return null
    if (url.protocol === 'https:' || (url.protocol === 'http:' && url.origin === base)) return url
  } catch {
    return null
  }
  return null
}

export function createLandingApi(origin = window.location.origin) {
  const api = createClient<PublicPaths>({
    baseUrl: origin,
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
  })

  return {
    async site(signal: AbortSignal) {
      const site = responseData(
        await api.GET('/api/public/site', { cache: 'no-store', signal }),
      )
      const panel = safeUrl(site.panel_url)
      return {
        ...site,
        logo_url: sameOriginLogo(site.logo_url, origin),
        panel_url: panel?.pathname === '/' && !panel.search && !panel.hash ? panel.href : null,
        terms_url: safeUrl(site.terms_url)?.href ?? null,
        privacy_url: safeUrl(site.privacy_url)?.href ?? null,
      }
    },
    async plans(signal: AbortSignal) {
      return responseData(await api.GET('/api/public/plans', { signal }))
    },
    async plan(slug: string, signal: AbortSignal) {
      if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) return null
      const result = await api.GET('/api/public/plans/{slug}', { params: { path: { slug } }, signal })
      return result.response.status === 404 ? null : responseData(result)
    },
    async signup(body: SignupRequest, csrfToken: string, signal: AbortSignal) {
      checkResponse(await api.POST('/api/public/signup', {
        body,
        params: { header: { [CSRF_HEADER]: csrfToken } },
        cache: 'no-store',
        signal,
      }))
    },
  }
}

export const landingApiKey: InjectionKey<ReturnType<typeof createLandingApi>> = Symbol('landingApi')

export function useLandingApi() {
  const api = inject(landingApiKey)
  if (!api) throw new Error(t('theLandingApiClientIsUnavailable'))
  return api
}
