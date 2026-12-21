import type { InjectionKey, ShallowRef } from 'vue'

import type { components } from './api/schema'

export const DEFAULT_BRAND_NAME = 'LUDOM PANEL'
type SiteBranding = Pick<components['schemas']['PublicSiteView'], 'brand_name' | 'logo_url' | 'default_locale'>
export const panelBrandingKey: InjectionKey<{
  data: Readonly<ShallowRef<SiteBranding | null>>
  refresh: () => Promise<void>
}> = Symbol('panelBranding')

export function sameOriginLogo(value: string | null | undefined, origin: string) {
  if (!value) return null
  try {
    const url = new URL(value, origin)
    if ((url.protocol === 'https:' || url.protocol === 'http:') && url.origin === origin
        && !url.username && !url.password) return url.href
  } catch {
    // Use the bundled logo for invalid URLs.
  }
  return null
}
