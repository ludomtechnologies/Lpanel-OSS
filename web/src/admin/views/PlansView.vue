<script setup lang="ts">
import { formatNumber } from '../../shared/format'
import { t } from '../../shared/i18n'

import PhpPlanFields from '../../shared/components/PhpPlanFields.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import { useConfirmation } from '../../shared/confirmation'
import Badge from '../../shared/components/StatusPill.vue'
import DataTable from '../../shared/components/DataTable.vue'
import RowActions from '../../shared/components/RowActions.vue'
import EmptyState from '../../shared/components/EmptyState.vue'
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

import { ApiError } from '../../shared/api/panel'
import { useToasts } from '../../shared/toasts'
import { useAdminApi, type AdminSchema } from '../api'
import { splitLines, useAction, useResource } from '../resource'
import ResourceState from '../../shared/components/PanelResourceState.vue'

type Plan = AdminSchema['AdminPlanView']
type PlanId = Plan['id']
const resourceFields = [
  { key: 'cpu_percent', get label() { return t('cpu') }, min: 1, max: 6400 },
  { key: 'memory_max_mb', get label() { return t('memoryMaxMib') }, min: 128, max: 1048576 },
  { key: 'memory_high_mb', get label() { return t('memoryHighMib') }, min: 64, max: 1048576 },
  { key: 'io_weight', get label() { return t('relativeDiskIOWeight') }, min: 1, max: 10000 },
  { key: 'io_read_mib_s', get label() { return t('diskReadLimitMibS') }, min: 1, max: 65536 },
  { key: 'io_write_mib_s', get label() { return t('diskWriteLimitMibS') }, min: 1, max: 65536 },
  { key: 'tasks_max', get label() { return t('maximumTasks') }, min: 32, max: 1048576 },
] as const
type ResourceField = typeof resourceFields[number]['key']
type ResourceForm = Partial<Record<ResourceField, number | string | null>>
type PlanForm = Required<Omit<AdminSchema['PlanCreate'], 'features' | 'sort_order' | 'mail_quota_mb' | 'inode_limit' | 'resource_limits'>> & { featureLines: string; mail_quota_mb: number | string; inode_limit: number | string; resourceLimits: ResourceForm }

const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const api = useAdminApi()
const loadPhp = async (signal: globalThis.AbortSignal) => (await api.system(signal)).php_versions ?? []
const route = useRoute()
const toast = useToasts()
const { data, pending, error, refresh } = useResource(api.plans, () => t('couldNotLoadPlans'))
const { busy, run } = useAction()
const plans = ref<Plan[]>([])
const savedOrder = ref<PlanId[]>([])
const dragging = ref<PlanId | null>(null)
const editing = ref<{ original: Plan | null; form: PlanForm } | null>(null)
const dirty = computed(() => plans.value.some((plan, index) => plan.id !== savedOrder.value[index]))
const locked = computed(() => busy.value || Boolean(editing.value))

watch(data, (catalog) => {
  plans.value = [...(catalog?.plans ?? [])]
  savedOrder.value = plans.value.map(({ id }) => id)
})

function edit(plan?: Plan) {
  if (plan) {
    const permissions = {
      allow_remote_mysql: plan.allow_remote_mysql ?? false,
      max_remote_mysql_sources: plan.max_remote_mysql_sources ?? 5,
      allow_node: plan.allow_node ?? true,
      allow_python: plan.allow_python ?? true,
      allow_redis: plan.allow_redis ?? true,
    }
    const runtimeLimits = plan.runtime_limits
      ? { ...plan.runtime_limits, build_minutes: plan.runtime_limits.build_minutes ?? 5 } : null
    editing.value = {
      original: { ...plan, ...permissions, runtime_limits: runtimeLimits, php_allowed_versions: plan.php_allowed_versions ?? [], php_default_version: plan.php_default_version ?? null },
      form: {
        name: plan.name, slug: plan.slug, description: plan.description, price_cents: plan.price_cents,
        currency: plan.currency, period: plan.period, disk_mb: plan.disk_mb, mail_quota_mb: plan.mail_quota_mb ?? '', bandwidth_gb: plan.bandwidth_gb,
        inode_limit: plan.inode_limit ?? '', dedicated_ips: plan.dedicated_ips ?? 0,
        max_sites: plan.max_sites, max_databases: plan.max_databases, max_domain_attachments: plan.max_domain_attachments,
        max_db_user_connections: plan.max_db_user_connections, max_cron_jobs: plan.max_cron_jobs, is_public: plan.is_public,
        ssh_enabled: plan.ssh_enabled,
        php_allowed_versions: plan.php_allowed_versions ?? [],
        php_default_version: plan.php_default_version ?? null,
        ...permissions,
        laravel_limits: plan.laravel_limits ? { ...plan.laravel_limits } : null,
        runtime_limits: runtimeLimits ? { ...runtimeLimits } : null,
        resourceLimits: { ...plan.resource_limits },
        featureLines: plan.features.join('\n'),
      },
    }
    return
  }
  editing.value = {
    original: null,
    form: {
      name: '', slug: '', description: '', price_cents: 0, currency: 'USD', period: 'monthly',
      disk_mb: 1024, mail_quota_mb: '', bandwidth_gb: 10, inode_limit: '', dedicated_ips: 0, max_sites: 1, max_databases: 1,
      max_db_user_connections: 20, max_cron_jobs: 5, max_domain_attachments: 10, ssh_enabled: false, featureLines: '', is_public: false,
      allow_node: true, allow_python: true, allow_redis: true,
      allow_remote_mysql: false, max_remote_mysql_sources: 5,
      php_allowed_versions: [], php_default_version: null,
      laravel_limits: null,
      runtime_limits: null,
      resourceLimits: {},
    },
  }
}

watch([data, () => route?.query.create], ([catalog, create], previous) => {
  if (catalog && create === '1' && (!previous?.[0] || previous[1] !== create) && !locked.value && !dirty.value) edit()
}, { immediate: true })

function toggleLaravel() {
  if (!editing.value) return
  editing.value.form.laravel_limits = editing.value.form.laravel_limits
    ? null
    : { memory_mb: 0, cpu_percent: 0, tasks_max: 0 }
}

function toggleRuntime() {
  if (!editing.value) return
  editing.value.form.runtime_limits = editing.value.form.runtime_limits
    ? null
    : { memory_mb: 256, cpu_percent: 100, tasks_max: 64, build_minutes: 5 }
}

function sameLimits(left: AdminSchema['RuntimeLimits'] | null | undefined, right: AdminSchema['RuntimeLimits'] | null | undefined) {
  return left?.memory_mb === right?.memory_mb && left?.cpu_percent === right?.cpu_percent
    && left?.tasks_max === right?.tasks_max
}

function save() {
  if (!editing.value) return
  const { original, form: { featureLines, laravel_limits, runtime_limits, resourceLimits, php_allowed_versions, ...fields } } = editing.value
  const limits: AdminSchema['AccountResourceLimits'] = {}
  for (const { key } of resourceFields) {
    const value = resourceLimits[key]
    if (typeof value === 'number') limits[key] = value
  }
  const resource_limits = Object.keys(limits).length ? limits : null
  const body = { ...fields, mail_quota_mb: fields.mail_quota_mb === '' ? null : Number(fields.mail_quota_mb), inode_limit: fields.inode_limit === '' ? null : Number(fields.inode_limit), name: fields.name.trim(), currency: fields.currency.toUpperCase(), features: splitLines(featureLines) }
  void run(async (signal) => {
    if (!original) {
      await api.createPlan({ ...body, laravel_limits, runtime_limits, php_allowed_versions, ...(resource_limits ? { resource_limits } : {}) })
    } else {
      const patch: AdminSchema['PlanUpdate'] = { revision: original.revision }
      for (const field of Object.keys(fields) as (keyof typeof fields)[]) {
        if (body[field] !== original[field]) Object.assign(patch, { [field]: body[field] })
      }
      if (featureLines !== original.features.join('\n')
        && (body.features.length !== original.features.length
          || body.features.some((feature, index) => feature !== original.features[index]))) {
        patch.features = body.features
      }
      const originalPhp = original.php_allowed_versions ?? []
      if (php_allowed_versions.length !== originalPhp.length || php_allowed_versions.some(version => !originalPhp.includes(version))) {
        patch.php_allowed_versions = php_allowed_versions
      }
      if (!sameLimits(laravel_limits, original.laravel_limits)) patch.laravel_limits = laravel_limits
      if (!sameLimits(runtime_limits, original.runtime_limits) || runtime_limits?.build_minutes !== original.runtime_limits?.build_minutes) patch.runtime_limits = runtime_limits
      if (resourceFields.some(({ key }) => (original.resource_limits?.[key] ?? null) !== (limits[key] ?? null))) patch.resource_limits = resource_limits
      if (Object.keys(patch).length > 1) await api.updatePlan(original.id, patch, signal)
    }
    if (signal.aborted) return
    editing.value = null
    toast.show(t('planSaved'))
    await refresh()
  }, t('couldNotSaveThePlan'))
}

function requestRemove(plan: Plan) {
  if (locked.value || dirty.value) return
  confirmation.value = {
    title: t('deletePlan'),
    message: t('deleteThePlanName', { name: plan.name }),
    action: t('deletePlan'),
    danger: true,
    run: () => remove(plan),
  }
}

function remove(plan: Plan) {
  if (locked.value || dirty.value) return
  void run(async (signal) => {
    await api.deletePlan(plan.id)
    if (signal.aborted) return
    toast.show(t('planDeleted'))
    await refresh()
  }, t('couldNotDeleteThePlan'))
}

function move(from: number, to: number) {
  if (locked.value || from === to || !plans.value[from] || !plans.value[to]) return
  const [plan] = plans.value.splice(from, 1)
  plans.value.splice(to, 0, plan)
}

function startDrag(event: InstanceType<typeof globalThis.DragEvent>, id: PlanId) {
  if (!event.dataTransfer || locked.value) return
  dragging.value = id
  event.dataTransfer.effectAllowed = 'move'
  event.dataTransfer.setData('text/plain', String(id))
}

function drop(index: number) {
  const from = plans.value.findIndex(({ id }) => id === dragging.value)
  dragging.value = null
  move(from, index)
}

function cancelOrder() {
  const byId = new Map(plans.value.map((plan) => [plan.id, plan]))
  plans.value = savedOrder.value.flatMap((id) => byId.get(id) ?? [])
  dragging.value = null
}

function saveOrder() {
  const revision = data.value?.revision
  const ids = plans.value.map(({ id }) => id)
  if (ids.some((id) => typeof id === 'number' && !Number.isSafeInteger(id))) {
    toast.show(t('theCatalogContainsAPlanIdOutsideTheSupported'), 'error')
    return
  }
  void run(async (signal) => {
    try {
      if (revision) {
        const catalog = await api.reorderPlans({ ids, revision }, signal)
        if (signal.aborted) return
        data.value = catalog
      } else {
        await api.reorderPlansByIds({ ids, expected_ids: savedOrder.value }, signal)
        if (signal.aborted) return
        await refresh()
      }
      if (!signal.aborted) toast.show(t('planOrderSaved'))
    } catch (failure) {
      if (!signal.aborted && failure instanceof ApiError && failure.status === 409) await refresh()
      throw failure
    }
  }, t('couldNotSaveThePlanOrder'))
}
</script>

<template>
  <section>
    <PageHeader id="new-plan" tabindex="-1" :title="t('plans')" :description="t('managePlanLimitsPricingAndPublicAvailability')">
      <button class="primary" type="button" :disabled="locked || !data || pending || dirty" @click="edit()">{{ t('newPlan') }}</button>
      <template #secondary>
        <button type="button" :disabled="locked || pending || dirty" @click="refresh">{{ t('refresh') }}</button>
      </template>
    </PageHeader>

    <form v-if="editing" class="admin-surface admin-form" @submit.prevent="save">
      <h3>{{ editing.original ? t('editPlan') : t('newPlan') }}</h3>
      <fieldset :disabled="busy">
        <div class="form-grid">
          <label class="field">{{ t('name') }}<input v-model="editing.form.name" required pattern=".*\S.*"></label>
          <label class="field">{{ t('slug') }}<input v-model.trim="editing.form.slug" required pattern="[a-z0-9]+(-[a-z0-9]+)*"></label>
          <label class="field form-wide">{{ t('description') }}<textarea v-model.trim="editing.form.description" rows="3" /></label>
          <label class="field">{{ t('priceCents') }}<input v-model.number="editing.form.price_cents" type="number" min="0" required></label>
          <label class="field">{{ t('currency') }}<input v-model.trim="editing.form.currency" required pattern="[A-Za-z]{3}" maxlength="3"></label>
          <label class="field">{{ t('billingPeriod') }}
            <select v-model="editing.form.period">
              <option value="monthly">{{ t('monthly') }}</option><option value="yearly">{{ t('yearly') }}</option>
            </select>
          </label>
          <label class="field">{{ t('diskMib') }}<input v-model.number="editing.form.disk_mb" type="number" min="1" max="4294967295" required></label>
          <label class="field">{{ t('mailQuotaMib') }}<input v-model.number="editing.form.mail_quota_mb" type="number" min="0" max="1048576" :placeholder="t('useDefault')"></label>
          <label class="field">{{ t('monthlyBandwidthGb') }}<input v-model.number="editing.form.bandwidth_gb" type="number" min="0" required aria-describedby="bandwidth-cap-help"><span id="bandwidth-cap-help">{{ t('theCapBlocksNewRequestsAfterTheNextScan') }}</span></label>
          <label class="field">{{ t('inodeLimit') }}<input v-model.number="editing.form.inode_limit" type="number" min="1" max="2147483647" :placeholder="t('unlimited')"></label>
          <label class="field">{{ t('dedicatedIpsPerAccount') }}<input v-model.number="editing.form.dedicated_ips" type="number" min="0" max="1" required></label>
          <label class="field">{{ t('maximumSites') }}<input v-model.number="editing.form.max_sites" type="number" min="0" required></label>
          <label class="field">{{ t('aliasesAndParkedDomainsPerAccount') }}<input v-model.number="editing.form.max_domain_attachments" type="number" min="0" max="50" required></label>
          <label class="field">{{ t('maximumDatabases') }}<input v-model.number="editing.form.max_databases" type="number" min="0" required></label>
          <label class="field">{{ t('connectionsPerDatabaseLogin') }}<input v-model.number="editing.form.max_db_user_connections" type="number" min="1" max="100" required></label>
          <label v-if="editing.form.allow_remote_mysql" class="field">{{ t('remoteMysqlSourceRulesPerAccount') }}
            <input v-model.number="editing.form.max_remote_mysql_sources" type="number" min="1" max="32" required>
          </label>
          <label class="field">{{ t('cronJobsPerAccount') }}<input v-model.number="editing.form.max_cron_jobs" type="number" min="0" max="20" required></label>
          <label class="field form-wide">{{ t('featuresOnePerLine') }}<textarea v-model="editing.form.featureLines" rows="3" /></label>
        </div>
        <fieldset>
          <legend>{{ t('accountResourceLimits') }}</legend>
          <p>{{ t('blankLimitsAreUnlimitedABlankIOWeight') }}</p>
          <div class="form-grid">
            <label v-for="{ key, label, min, max } in resourceFields" :key="key" class="field">{{ label }}
              <input v-model.number="editing.form.resourceLimits[key]" type="number" :min="min" :max="max">
            </label>
          </div>
        </fieldset>
        <label class="actions">
          <input v-model="editing.form.allow_remote_mysql" type="checkbox">
          {{ t('allowRemoteMysqlAccess') }}
        </label>
        <label class="actions">
          <input type="checkbox" :checked="editing.form.laravel_limits !== null" @change="toggleLaravel">
          {{ t('allowNewLaravelInstallations') }}
        </label>
        <div v-if="editing.form.laravel_limits" class="form-grid">
          <label class="field">{{ t('laravelMemoryMib') }}<input v-model.number="editing.form.laravel_limits.memory_mb" type="number" min="1" max="4294967295" required></label>
          <label class="field">{{ t('laravelCpu') }}<input v-model.number="editing.form.laravel_limits.cpu_percent" type="number" min="1" max="4294967295" required></label>
          <label class="field">{{ t('laravelMaximumTasks') }}<input v-model.number="editing.form.laravel_limits.tasks_max" type="number" min="1" max="4294967295" required></label>
        </div>
        <div class="form-grid">
          <label><input v-model="editing.form.allow_node" type="checkbox"> {{ t('nodeJsApps') }}</label>
          <label><input v-model="editing.form.allow_python" type="checkbox"> {{ t('pythonApps') }}</label>
          <label><input v-model="editing.form.allow_redis" type="checkbox"> Redis</label>
        </div>
        <label class="actions">
          <input type="checkbox" :checked="editing.form.runtime_limits !== null" @change="toggleRuntime">
          {{ t('setCustomLimitsForNewHostedAppsAndRedis') }}
        </label>
        <div v-if="editing.form.runtime_limits" class="form-grid">
          <label class="field">{{ t('serviceMemoryMib') }}<input v-model.number="editing.form.runtime_limits.memory_mb" type="number" min="64" max="65536" required></label>
          <label class="field">{{ t('serviceCpu') }}<input v-model.number="editing.form.runtime_limits.cpu_percent" type="number" min="1" max="6400" required></label>
          <label class="field">{{ t('buildTimeMinutes') }}<input v-model.number="editing.form.runtime_limits.build_minutes" type="number" min="1" max="30" required></label>
          <label class="field">{{ t('maximumServiceTasks') }}<input v-model.number="editing.form.runtime_limits.tasks_max" type="number" min="1" max="4096" required></label>
        </div>
        <label v-if="editing.original?.reseller_id == null" class="actions"><input v-model="editing.form.is_public" type="checkbox">{{ t('publishOnTheLandingPage') }}</label>
        <PhpPlanFields v-model:allowed="editing.form.php_allowed_versions"
          v-model:default-version="editing.form.php_default_version" :load="loadPhp" show-default />
        <label class="actions"><input v-model="editing.form.ssh_enabled" type="checkbox">{{ t('allowJailedSsh') }}</label>
        <div class="actions form-actions">
          <button class="primary" type="submit">{{ t('savePlan') }}</button>
          <button type="button" @click="editing = null">{{ t('cancel') }}</button>
        </div>
      </fieldset>
    </form>

    <div v-if="dirty" class="admin-banner">
      <span role="status">{{ t('planOrderHasUnsavedChanges') }}</span>
      <div class="actions">
        <button class="primary" type="button" :disabled="locked" @click="saveOrder">{{ t('saveOrder') }}</button>
        <button type="button" :disabled="locked" @click="cancelOrder">{{ t('cancel') }}</button>
      </div>
    </div>

    <ResourceState :pending="pending" :error="error" @retry="refresh">
      <DataTable v-if="plans.length" :label="t('plans')">
        <thead role="rowgroup">
          <tr role="row">
            <th role="columnheader" scope="col">{{ t('order') }}</th><th role="columnheader" scope="col">{{ t('plan') }}</th><th role="columnheader" scope="col">{{ t('price') }}</th>
            <th role="columnheader" scope="col">{{ t('visibility') }}</th><th role="columnheader" scope="col">{{ t('actions') }}</th>
          </tr>
        </thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="(plan, index) in plans" :key="plan.id" :class="{ dragging: dragging === plan.id }"
            @dragover="dragging !== null && $event.preventDefault()" @drop.prevent="drop(index)">
            <td role="cell" :data-label="t('order')">
              <div class="actions reorder">
                <span
                  v-if="plans.length > 1"
                  :draggable="!locked"
                  class="drag-handle"
                  :title="t('dragToReorder')"
                  aria-hidden="true"
                  @dragstart="startDrag($event, plan.id)"
                  @dragend="dragging = null"
                >⠿</span>
                <button type="button" :disabled="locked || index === 0" :aria-label="t('moveNameUp', { name: plan.name })" @click="move(index, index - 1)">↑</button>
                <button type="button" :disabled="locked || index === plans.length - 1" :aria-label="t('moveNameDown', { name: plan.name })" @click="move(index, index + 1)">↓</button>
              </div>
            </td>
            <th role="rowheader" scope="row">
              {{ plan.name }}
              <small v-if="plan.reseller_id != null">{{ t('planIdResellerResellerId', { id: plan.id, reseller_id: plan.reseller_id }) }}</small>
              <small v-else>{{ plan.slug }}</small>
            </th>
            <td role="cell" :data-label="t('price')">{{ t('planPrice', { currency: plan.currency, amount: formatNumber(plan.price_cents / 100, {
              minimumFractionDigits: 2, maximumFractionDigits: 2, useGrouping: false,
            }), period: t(plan.period === 'monthly' ? 'month' : 'year') }) }}</td>
            <td role="cell" :data-label="t('visibility')"><Badge :tone="plan.is_public ? 'success' : undefined">{{ plan.is_public ? t('published') : t('private2') }}</Badge></td>
            <td role="cell" :data-label="t('actions')">
              <RowActions :label="t('actionsForName', { name: plan.name })">
                <button type="button" :disabled="locked || dirty" @click="edit(plan)">{{ t('edit') }}</button>
                <button class="danger" type="button" :disabled="locked || dirty" @click="requestRemove(plan)">{{ t('delete') }}</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <EmptyState v-else :title="t('noPlans')" />
    </ResourceState>
    <ConfirmDialog
      v-if="confirmation"
      :title="confirmation.title"
      :message="confirmation.message"
      :action="confirmation.action"
      :danger="confirmation.danger"
      @close="closeConfirmation"
      @confirm="confirmAction"
    />
  </section>
</template>
