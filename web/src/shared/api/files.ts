import { checkResponse, responseData, type PanelApi } from './panel'
import type { components, paths } from './schema'

export type FileEntry = components['schemas']['FileEntryView']
export type FileChange = NonNullable<paths['/api/client/files/{account_id}/changes']['post']['requestBody']>['content']['application/json']
export type ArchiveFormat = components['schemas']['FileArchive']['format']

export function createFilesApi({ role, client }: PanelApi) {
  const admin = role === 'admin'
  return {
    async accounts(signal: AbortSignal) {
      return responseData(await client.GET(admin ? '/api/admin/files/accounts' : '/api/client/files/accounts', { signal }))
    },
    async browse(account_id: string, path: string, after: string | undefined, signal: AbortSignal) {
      const endpoint = admin ? '/api/admin/files/{account_id}/entries' : '/api/client/files/{account_id}/entries'
      return responseData(await client.GET(endpoint, { params: { path: { account_id }, query: { path, after } }, signal }))
    },
    async text(account_id: string, path: string, signal: AbortSignal) {
      const endpoint = admin ? '/api/admin/files/{account_id}/text' : '/api/client/files/{account_id}/text'
      return responseData(await client.GET(endpoint, { params: { path: { account_id }, query: { path } }, signal }))
    },
    async change(account_id: string, body: FileChange, signal: AbortSignal) {
      const endpoint = admin ? '/api/admin/files/{account_id}/changes' : '/api/client/files/{account_id}/changes'
      checkResponse(await client.POST(endpoint, { params: { path: { account_id } }, body, signal }))
    },
    async upload(account_id: string, path: string, file: File, signal: AbortSignal) {
      const endpoint = admin ? '/api/admin/files/{account_id}/upload' : '/api/client/files/{account_id}/upload'
      checkResponse(await client.PUT(endpoint, {
        params: { path: { account_id }, query: { path, size: file.size } },
        headers: { 'Content-Type': 'application/octet-stream' },
        body: '',
        bodySerializer: () => file,
        signal,
      }))
    },
    downloadUrl(accountId: string, path: string) {
      return `/api/${role}/files/${encodeURIComponent(accountId)}/download?${new URLSearchParams({ path })}`
    },
  }
}
