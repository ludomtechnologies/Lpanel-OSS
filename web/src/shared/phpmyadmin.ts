import type { components } from './api/schema'
import { useAction } from './resource'

export function usePhpMyAdmin(
  launch: (id: number, signal: AbortSignal) => Promise<components['schemas']['PhpMyAdminLaunch']>,
) {
  const { busy, run } = useAction()

  function open(id: number) {
    void run(async (signal) => {
      const { url } = await launch(id, signal)
      if (!signal.aborted) {
        globalThis.location.assign(url)
      }
    }, 'Could not open phpMyAdmin.')
  }

  return { busy, open }
}
