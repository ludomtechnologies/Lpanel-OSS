import { t } from './i18n'

import type { components } from './api/schema'
import { useAction } from './resource'

export function usePhpMyAdmin<Id extends number | string>(
  launch: (id: Id, signal: AbortSignal) => Promise<components['schemas']['PhpMyAdminLaunch']>,
) {
  const { busy, run } = useAction()

  function open(id: Id) {
    void run(async (signal) => {
      const { url } = await launch(id, signal)
      if (!signal.aborted) {
        globalThis.location.assign(url)
      }
    }, t('couldNotOpenPhpmyadmin'))
  }

  return { busy, open }
}
