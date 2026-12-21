<script setup lang="ts">
import { t } from '../../shared/i18n'
import { ref } from 'vue'

import { checkResponse, responseData, usePanelApi } from '../../shared/api/panel'
import type { components } from '../../shared/api/schema'
import Button from '../../shared/components/AppButton.vue'
import ConfirmDialog from '../../shared/components/ConfirmDialog.vue'
import DataTable from '../../shared/components/DataTable.vue'
import PageHeader from '../../shared/components/PageHeader.vue'
import Card from '../../shared/components/PanelCard.vue'
import PlanCapacityFields from '../../shared/components/PlanCapacityFields.vue'
import PhpPlanFields from '../../shared/components/PhpPlanFields.vue'
import ResourceState from '../../shared/components/PanelResourceState.vue'
import { useConfirmation } from '../../shared/confirmation'
import { useAction, useResource } from '../../shared/resource'
import { useToasts } from '../../shared/toasts'

type Plan = components['schemas']['ResellerPlanView']
type PlanFields = components['schemas']['ResellerPlanFields']
const api = usePanelApi().client
const loadPhp = async (signal: globalThis.AbortSignal) => responseData(await api.GET('/api/reseller/plans/php-versions', { signal })).versions
const toast = useToasts()
const { data, pending, error, refresh } = useResource(async (signal) => {
  const [plans, privileges, allocation] = await Promise.all([
    api.GET('/api/reseller/plans', { signal }).then(responseData),
    api.GET('/api/reseller/privileges', { signal }).then(responseData),
    api.GET('/api/reseller/allocation', { signal }).then(responseData),
  ])
  return { plans, privileges, allocation }
}, t('couldNotLoadYourPlans'))
const { busy, run } = useAction()
const { confirmation, closeConfirmation, confirmAction } = useConfirmation()
const form = ref<{ original?: Pick<Plan, 'id' | 'revision'>; fields: PlanFields }>()

function edit(plan?: Plan) {
  if (plan) {
    const { id, revision, ...fields } = plan
    form.value = { original: { id, revision }, fields: { ...fields, php_allowed_versions: fields.php_allowed_versions ?? [] } }
  } else {
    form.value = { fields: {
      name: '', description: '', currency: 'USD', period: 'monthly', price_cents: 0,
      disk_mb: 1, bandwidth_gb: 0, max_sites: 0, max_databases: 0, inode_limit: data.value?.privileges.inode_limit ?? null, dedicated_ips: 0,
    } }
  }
}

function save() {
  if (!form.value) return
  const { original, fields } = form.value
  void run(async (signal) => {
    checkResponse(original
      ? await api.PUT('/api/reseller/plans/{id}', { signal, params: { path: { id: original.id } }, body: { ...fields, revision: original.revision } })
      : await api.POST('/api/reseller/plans', { signal, body: fields }))
    if (signal.aborted) return
    form.value = undefined
    toast.show(t('planSaved'))
    await refresh()
  }, t('couldNotSaveThePlan'))
}

function remove(plan: Plan) {
  confirmation.value = {
    title: t('deletePlan'),
    message: t('deleteName2', { name: plan.name }),
    action: t('deletePlan'),
    danger: true,
    run: () => {
      void run(async (signal) => {
        checkResponse(await api.DELETE('/api/reseller/plans/{id}', { signal, params: { path: { id: plan.id } } }))
        if (signal.aborted) return
        toast.show(t('planDeleted'))
        await refresh()
      }, t('couldNotDeleteThePlan'))
    },
  }
}
</script>

<template>
  <div class="reseller-layout">
    <PageHeader :title="t('plans')" :description="t('manageTheHostingPlansAndCapacityAssigned')">
        <Button v-if="data?.privileges.can_manage_plans" variant="primary" :disabled="Boolean(form) || busy || data.plans.length >= data.privileges.max_plans" @click="edit()">{{ t('createPlan') }}</Button>
    </PageHeader>
    <ResourceState :pending="pending" :error="error" @retry="refresh" />
    <template v-if="data">
      <div class="actions">
        <span>{{ t('lengthOfMaxplansPlanSlotsUsed', { length: data.plans.length, maxPlans: data.privileges.max_plans }) }}</span>
      </div>
      <dl class="client-grid" :aria-label="t('accountQuotaAllocations')">
        <div><dt>{{ t('diskReserved') }}</dt><dd>{{ t('diskmbDiskmb2Mib', { diskMb: data.allocation.disk_mb, diskMb2: data.privileges.disk_mb }) }}</dd></div>
        <div><dt>{{ t('hostingAccounts') }}</dt><dd>{{ data.allocation.accounts }}</dd></div>
        <div><dt>{{ t('monthlyBandwidthReserved') }}</dt><dd>{{ t('bandwidthgbBandwidthgb2Gb', { bandwidthGb: data.allocation.bandwidth_gb, bandwidthGb2: data.privileges.bandwidth_gb }) }}</dd></div>
        <div><dt>{{ t('inodesReserved') }}</dt><dd>{{ data.allocation.inode_limit ?? t('unlimited') }} / {{ data.privileges.inode_limit ?? t('unlimited') }}</dd></div>
        <div><dt>{{ t('dedicatedIpsReserved') }}</dt><dd>{{ data.allocation.dedicated_ips }} / {{ data.privileges.dedicated_ips ?? 0 }}</dd></div>
      </dl>
      <Card v-if="form && data.privileges.can_manage_plans">
        <h2>{{ form.original ? t('editPlan') : t('createPlan') }}</h2>
        <form class="reseller-layout" @submit.prevent="save">
          <label class="field">{{ t('name') }} <input v-model="form.fields.name" maxlength="128" required></label>
          <label class="field">{{ t('description') }} <textarea v-model="form.fields.description" maxlength="4096" rows="3" /></label>
          <div class="client-grid">
            <label class="field">{{ t('priceMinorUnits') }} <input v-model.number="form.fields.price_cents" type="number" min="0" max="9007199254740991" required></label>
            <label class="field">{{ t('currency') }} <input v-model="form.fields.currency" pattern="[A-Z]{3}" maxlength="3" required></label>
            <label class="field">{{ t('billingPeriod') }}
              <select v-model="form.fields.period"><option value="monthly">{{ t('monthly') }}</option><option value="yearly">{{ t('yearly') }}</option></select>
            </label>
          </div>
          <PlanCapacityFields
            :capacity="form.fields"
            :ceiling="data.privileges"
            @change="(key, value) => { if (form) form.fields[key] = value }"
            @inodes="(value) => { if (form) form.fields.inode_limit = value }"
          />
          <PhpPlanFields :allowed="form.fields.php_allowed_versions ?? []"
            v-model:default-version="form.fields.php_default_version" :load="loadPhp" show-default
            :empty-label="t('inheritPhpAllocation')"
            @update:allowed="selection => { if (form) form.fields.php_allowed_versions = selection }" />
          <div class="actions">
            <Button variant="primary" type="submit" :loading="busy">{{ t('savePlan') }}</Button>
            <Button :disabled="busy" @click="form = undefined">{{ t('cancel') }}</Button>
          </div>
        </form>
      </Card>
      <DataTable v-if="data.plans.length" :label="t('plans')" :rows="data.plans" :search-text="item => item.name" :sort-text="item => item.name" v-slot="{ rows: displayed }">
        <thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">{{ t('plan') }}</th><th role="columnheader" scope="col">{{ t('disk') }}</th><th role="columnheader" scope="col">{{ t('bandwidth') }}</th><th role="columnheader" scope="col">{{ t('inodes') }}</th><th role="columnheader" scope="col">{{ t('dedicatedIps') }}</th><th role="columnheader" scope="col">{{ t('sites') }}</th><th role="columnheader" scope="col">{{ t('databases') }}</th><th role="columnheader" v-if="data.privileges.can_manage_plans" scope="col">{{ t('actions') }}</th></tr></thead>
        <tbody role="rowgroup">
          <tr role="row" v-for="plan in displayed" :key="plan.id">
            <th role="rowheader" scope="row">{{ plan.name }}</th>
            <td role="cell" :data-label="t('disk')">{{ plan.disk_mb }} MiB</td>
            <td role="cell" :data-label="t('bandwidth')">{{ plan.bandwidth_gb }} GB</td>
            <td role="cell" :data-label="t('inodes')">{{ plan.inode_limit ?? t('unlimited') }}</td>
            <td role="cell" :data-label="t('dedicatedIps')">{{ plan.dedicated_ips }}</td>
            <td role="cell" :data-label="t('sites')">{{ plan.max_sites }}</td>
            <td role="cell" :data-label="t('databases')">{{ plan.max_databases }}</td>
            <td role="cell" v-if="data.privileges.can_manage_plans" :data-label="t('actions')">
              <div class="actions">
                <Button :disabled="busy || Boolean(form)" @click="edit(plan)">{{ t('edit') }}</Button>
                <Button variant="danger" :disabled="busy || Boolean(form)" @click="remove(plan)">{{ t('delete') }}</Button>
              </div>
            </td>
          </tr>
        </tbody>
      </DataTable>
      <p v-else>{{ t('noPlansYet') }}</p>
    </template>
    <ConfirmDialog v-if="confirmation" v-bind="confirmation" @close="closeConfirmation" @confirm="confirmAction" />
  </div>
</template>
