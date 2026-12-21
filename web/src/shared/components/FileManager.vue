<script setup lang="ts">
import { formatNumber } from '../format'
import { t } from '../i18n'
import { computed, onScopeDispose, ref, watch } from 'vue'

import { createFilesApi, type ArchiveFormat, type FileChange, type FileEntry } from '../api/files'
import { apiErrorMessage, usePanelApi } from '../api/panel'
import { useResource } from '../resource'
import AppButton from './AppButton.vue'
import ConfirmDialog from './ConfirmDialog.vue'
import DataTable from './DataTable.vue'
import EmptyState from './EmptyState.vue'
import PageHeader from './PageHeader.vue'
import PanelCard from './PanelCard.vue'
import PanelResourceState from './PanelResourceState.vue'

type EntryAction = 'rename' | 'move' | 'copy' | 'delete' | 'chmod' | 'extract' | 'compress' | 'write_text'
type Editor = { action: 'file' | 'folder' } | { action: 'upload' } | { action: EntryAction; entry: FileEntry }

const props = defineProps<{ accountId?: string; initialFolder?: string }>()
const api = createFilesApi(usePanelApi())
const { data: accounts, pending, error: accountError, refresh: refreshAccounts } = useResource(
  (signal) => api.accounts(signal), t('couldNotLoadTheHostingAccounts'),
)
const chosen = ref('')
const account = computed(() => props.accountId === undefined
  ? accounts.value?.find(({ id }) => id === chosen.value) ?? accounts.value?.[0]
  : accounts.value?.find(({ id }) => id === props.accountId))
const folder = ref('')
const entries = ref<FileEntry[]>([])
const cursor = ref<string | null>(null)
const editor = ref<Editor>()
const target = ref('')
const mode = ref('')
const text = ref('')
const revision = ref('')
const format = ref<ArchiveFormat>('zip')
const upload = ref<InstanceType<typeof globalThis.File>>()
const busy = ref(false)
const loaded = ref(false)
const error = ref('')
const notice = ref('')
const lifetime = new globalThis.AbortController()
onScopeDispose(() => lifetime.abort())

const title = computed(() => {
  const action = editor.value?.action
  if (!action) return ''
  return {
    file: t('newFile'), folder: t('newFolder'), upload: t('uploadFile'), rename: t('rename'),
    move: t('move'), copy: t('copy'), delete: t('delete'), chmod: t('changePermissions'),
    extract: t('extractArchive'), compress: t('compress'), write_text: t('editText'),
  }[action]
})

const folderPath = (name: string) => folder.value ? `${folder.value}/${name}` : name
const up = () => folder.value.split('/').slice(0, -1).join('/')

async function perform(action: () => Promise<void>, fallback: string) {
  if (busy.value) return
  error.value = ''
  notice.value = ''
  busy.value = true
  try {
    await action()
  } catch (cause) {
    if (!lifetime.signal.aborted) error.value = apiErrorMessage(cause, fallback)
  } finally {
    busy.value = false
  }
}

async function load(accountId: string, path: string, append = false) {
  const page = await api.browse(accountId, path, append ? cursor.value ?? undefined : undefined, lifetime.signal)
  folder.value = path
  entries.value = append ? [...entries.value, ...page.entries] : page.entries
  cursor.value = page.next
  loaded.value = true
}

function navigate(path: string, append = false) {
  const id = account.value?.id
  if (!id) return
  editor.value = undefined
  void perform(() => load(id, path, append), t('couldNotOpenTheFolder'))
}

watch(() => account.value?.id, () => {
  entries.value = []
  folder.value = props.initialFolder ?? ''
  loaded.value = false
  navigate(folder.value)
}, { immediate: true })

async function openEditor(selected: Editor) {
  const id = account.value?.id
  if (!id || busy.value) return
  editor.value = undefined
  error.value = ''
  notice.value = ''
  target.value = ''
  mode.value = ''
  text.value = ''
  revision.value = ''
  upload.value = undefined
  format.value = 'zip'
  if ('entry' in selected) {
    const { action, entry } = selected
    const path = folderPath(entry.name)
    switch (action) {
      case 'rename': target.value = entry.name; break
      case 'move': target.value = path; break
      case 'copy': target.value = `${path}.copy`; break
      case 'chmod': mode.value = entry.mode.toString(8).padStart(3, '0'); break
      case 'compress': target.value = `${path}.zip`; break
      case 'extract':
        format.value = /\.(?:tar\.gz|tgz)$/i.test(path) ? 'tar_gz' : 'zip'
        target.value = path.replace(/\.(?:zip|tar\.gz|tgz)$/i, '') || `${path}.extracted`
        if (target.value === path || target.value.endsWith('/')) target.value = `${path}.extracted`
        break
      case 'write_text':
        await perform(async () => {
          const snapshot = await api.text(id, path, lifetime.signal)
          text.value = snapshot.text
          revision.value = snapshot.revision
          editor.value = selected
        }, t('couldNotOpenTheTextFile'))
        return
    }
  }
  editor.value = selected
}

function archiveFormatChanged(next: ArchiveFormat) {
  const selected = editor.value
  if (selected?.action === 'compress') {
    const base = folderPath(selected.entry.name)
    if (target.value === `${base}.${format.value === 'zip' ? 'zip' : 'tar.gz'}`) {
      target.value = `${base}.${next === 'zip' ? 'zip' : 'tar.gz'}`
    }
  }
  format.value = next
}

function fileChange(selected: Exclude<Editor, { action: 'upload' }>): FileChange {
  if (!('entry' in selected)) {
    return { action: 'create', path: folderPath(target.value), directory: selected.action === 'folder' }
  }
  const path = folderPath(selected.entry.name)
  switch (selected.action) {
    case 'rename': return { action: 'move', path, destination: folderPath(target.value) }
    case 'move':
    case 'copy': return { action: selected.action, path, destination: target.value }
    case 'compress':
    case 'extract': return { action: selected.action, path, destination: target.value, format: format.value }
    case 'delete': return { action: 'delete', path }
    case 'chmod': return { action: 'chmod', path, mode: Number.parseInt(mode.value, 8) }
    case 'write_text': return { action: 'write_text', path, text: text.value, revision: revision.value }
  }
}

const editorNeedsName = computed(() => editor.value && ['file', 'folder', 'rename'].includes(editor.value.action))
const editorNeedsDestination = computed(() => editor.value && ['move', 'copy', 'compress', 'extract'].includes(editor.value.action))

function submit() {
  const id = account.value?.id
  const selected = editor.value
  if (!id || !selected) return
  if (editorNeedsName.value && (target.value.includes('/') || !target.value)) {
    error.value = t('enterASingleFileOrFolderName')
    return
  }
  if (selected.action === 'chmod' && !/^[0-7][0145]{2}$/.test(mode.value)) {
    error.value = t('enterThreeOctalDigitsWithWriteAccess')
    return
  }
  if (selected.action === 'upload') {
    const file = upload.value
    if (!file) return
    if (file.size > 16 * 1024 * 1024) {
      error.value = t('uploadsAreLimitedTo16Mib')
      return
    }
    void perform(async () => {
      await api.upload(id, folderPath(file.name), file, lifetime.signal)
      editor.value = undefined
      await load(id, folder.value)
      notice.value = t('fileUploaded')
    }, t('couldNotUploadTheFile'))
    return
  }
  const change = fileChange(selected)
  void perform(async () => {
    await api.change(id, change, lifetime.signal)
    editor.value = undefined
    await load(id, folder.value)
    notice.value = t('changesSaved')
  }, t('couldNotCompleteTheFileOperation'))
}
</script>

<template>
  <section aria-labelledby="file-manager-title">
    <PageHeader :title="t('files')" :description="t('browseAndManageFilesInAHosting')" heading-id="file-manager-title" />
    <PanelResourceState :pending="pending" :error="accountError" @retry="refreshAccounts">
      <template v-if="account">
        <PanelCard class="file-controls">
          <label v-if="accountId === undefined" class="field">{{ t('hostingAccount') }}
            <select :value="account.id" :disabled="busy" @change="chosen = ($event.target as HTMLSelectElement).value">
              <option v-for="item in accounts" :key="item.id" :value="item.id">{{ item.username }}</option>
            </select>
          </label>
          <div class="file-location">
            <span>{{ t('folder') }}</span>
            <code>/{{ folder }}</code>
          </div>
          <div class="actions">
            <AppButton :disabled="busy || !folder" @click="navigate(up())">{{ t('up') }}</AppButton>
            <AppButton :disabled="busy" @click="navigate(folder)">{{ t('refresh') }}</AppButton>
            <AppButton :disabled="busy || !loaded" @click="openEditor({ action: 'folder' })">{{ t('newFolder') }}</AppButton>
            <AppButton :disabled="busy || !loaded" @click="openEditor({ action: 'file' })">{{ t('newFile') }}</AppButton>
            <AppButton variant="primary" :disabled="busy || !loaded" @click="openEditor({ action: 'upload' })">{{ t('upload') }}</AppButton>
          </div>
        </PanelCard>

        <p v-if="error" role="alert" class="form-error">{{ error }}</p>
        <p v-if="notice" role="status">{{ notice }}</p>

        <ConfirmDialog v-if="editor?.action === 'delete' && !busy" :title="t('delete')" :message="t('permanentlyDeleteNameValue', { name: editor.entry.name, value: editor.entry.kind === 'directory' ? t('andItsContents') : '' })"
          :action="t('confirmDelete')" verification="DELETE" danger @close="editor = undefined" @confirm="submit" />
        <PanelCard v-else-if="editor && editor.action !== 'delete'" class="file-editor">
          <form @submit.prevent="submit">
            <h3>{{ title }}</h3>
            <div class="form-scroll-area">
              <label v-if="editorNeedsName" class="field">{{ t('name') }}
                <input v-model="target" required maxlength="255" :disabled="busy">
              </label>
              <label v-if="editorNeedsDestination" class="field">{{ t('destinationRelativeToTheAccountHome') }}
                <input v-model="target" required maxlength="2048" :disabled="busy">
              </label>
              <label v-if="editor.action === 'compress' || editor.action === 'extract'" class="field">{{ t('archiveFormat') }}
                <select :value="format" :disabled="busy" @change="archiveFormatChanged(($event.target as HTMLSelectElement).value as ArchiveFormat)">
                  <option value="zip">{{ t('zip') }}</option>
                  <option value="tar_gz">tar.gz</option>
                </select>
              </label>
              <label v-if="editor.action === 'chmod'" class="field">{{ t('permissionsOctal') }}
                <input v-model="mode" required pattern="[0-7][0145]{2}" maxlength="3" :disabled="busy">
              </label>
              <label v-if="editor.action === 'write_text'" class="field">{{ t('contentsOfName', { name: editor.entry.name }) }}
                <textarea v-model="text" rows="12" maxlength="65536" :disabled="busy" spellcheck="false" />
              </label>
              <label v-if="editor.action === 'upload'" class="field">{{ t('fileUpTo16Mib') }}
                <input type="file" required :disabled="busy" @change="upload = ($event.target as HTMLInputElement).files?.[0]">
              </label>
            </div>
            <div class="actions form-action-bar">
              <AppButton type="submit" variant="primary" :loading="busy">
                {{ t('apply') }}
              </AppButton>
              <AppButton :disabled="busy" @click="editor = undefined">{{ t('cancel') }}</AppButton>
            </div>
          </form>
        </PanelCard>

        <DataTable v-if="entries.length" :label="t('files')" :rows="entries" :search-text="item => item.name" :sort-text="item => item.name" v-slot="{ rows: displayed }">
          <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('name') }}</th><th role="columnheader" scope="col">{{ t('size') }}</th><th role="columnheader" scope="col">{{ t('mode') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th></tr></thead>
          <tbody role="rowgroup">
            <tr role="row" v-for="entry in displayed" :key="entry.name">
              <th role="rowheader" scope="row">
                <button v-if="entry.kind === 'directory'" class="file-folder" type="button" :disabled="busy" @click="navigate(folderPath(entry.name))">{{ entry.name }}/</button>
                <span v-else>{{ entry.name }}<span v-if="entry.kind === 'symlink'"> {{ t('link') }}</span></span>
              </th>
              <td role="cell" :data-label="t('size')">{{ entry.kind === 'file' ? `${formatNumber(entry.size)} B` : '—' }}</td>
              <td role="cell" :data-label="t('mode')"><code>{{ entry.mode.toString(8).padStart(3, '0') }}</code></td>
              <td role="cell" :data-label="t('actions')">
                <details>
                  <summary :aria-label="t('actionsForName', { name: entry.name })">{{ t('actions') }}</summary>
                  <div class="actions file-actions">
                    <template v-if="entry.kind === 'file' || entry.kind === 'directory'">
                      <AppButton :disabled="busy" @click="openEditor({ action: 'rename', entry })">{{ t('rename') }}</AppButton>
                      <AppButton :disabled="busy" @click="openEditor({ action: 'move', entry })">{{ t('move') }}</AppButton>
                      <AppButton :disabled="busy" @click="openEditor({ action: 'copy', entry })">{{ t('copy') }}</AppButton>
                      <AppButton v-if="entry.can_chmod" :disabled="busy" @click="openEditor({ action: 'chmod', entry })">{{ t('permissions') }}</AppButton>
                      <AppButton :disabled="busy" @click="openEditor({ action: 'compress', entry })">{{ t('compress') }}</AppButton>
                    </template>
                    <template v-if="entry.kind === 'file'">
                      <a class="button-link" :href="api.downloadUrl(account.id, folderPath(entry.name))" download>{{ t('download') }}</a>
                      <AppButton :disabled="busy" @click="openEditor({ action: 'write_text', entry })">{{ t('editText') }}</AppButton>
                      <AppButton :disabled="busy" @click="openEditor({ action: 'extract', entry })">{{ t('extract') }}</AppButton>
                    </template>
                    <AppButton variant="danger" :disabled="busy" @click="openEditor({ action: 'delete', entry })">{{ t('delete') }}</AppButton>
                  </div>
                </details>
              </td>
            </tr>
          </tbody>
        </DataTable>
        <EmptyState v-else-if="loaded && !busy" :title="t('thisFolderIsEmpty')" />
        <AppButton v-if="cursor" :disabled="busy" @click="navigate(folder, true)">{{ t('loadMore') }}</AppButton>
      </template>
      <EmptyState v-else :title="t('noActiveHostingAccounts')" />
    </PanelResourceState>
  </section>
</template>

<style scoped>
.file-controls, .file-editor { margin-block-end: 1rem; padding: 1rem; }
.file-controls { display: grid; gap: .75rem; }
.file-location { display: flex; gap: .75rem; align-items: baseline; overflow-wrap: anywhere; }
.file-editor form { display: grid; gap: .75rem; }
.file-editor .form-scroll-area { gap: .75rem; }
.file-editor textarea { width: 100%; font-family: monospace; resize: vertical; }
.file-folder { color: var(--link); padding: 0; text-align: start; background: none; border: 0; }
.file-actions { margin-block: .5rem; }
</style>
