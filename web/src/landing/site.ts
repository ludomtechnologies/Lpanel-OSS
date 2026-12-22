import { t } from '../shared/i18n'

import { inject, type InjectionKey } from 'vue'

import { useResource } from '../shared/resource'
import type { PublicSite } from './api'

export const landingSiteKey: InjectionKey<ReturnType<typeof useResource<PublicSite>>> = Symbol('landingSite')

export function useLandingSite() {
  const site = inject(landingSiteKey)
  if (!site) throw new Error(t('theLandingSiteSettingsAreUnavailable'))
  return site
}
