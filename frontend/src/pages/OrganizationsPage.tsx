import { FormEvent, useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Building2,
  CheckCircle2,
  FolderTree,
  MailPlus,
  Shield,
  Trash2,
  Users,
  AlertTriangle,
} from 'lucide-react';
import { orgsApi } from '../services/api';

function formatGiB(bytes: number) {
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

export function OrganizationsPage() {
  const queryClient = useQueryClient();
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Create org form
  const [orgName, setOrgName] = useState('');
  const [orgDedup, setOrgDedup] = useState(true);
  const [orgRequireMfa, setOrgRequireMfa] = useState(false);

  // Accept invite form
  const [acceptToken, setAcceptToken] = useState('');

  // Department form
  const [deptName, setDeptName] = useState('');
  const [deptDesc, setDeptDesc] = useState('');

  // Member invite form
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState('backup_admin');
  const [inviteDeptId, setInviteDeptId] = useState('');
  const [lastDevInviteToken, setLastDevInviteToken] = useState<string | null>(null);

  const orgsQuery = useQuery({
    queryKey: ['organizations'],
    queryFn: orgsApi.list,
  });

  useEffect(() => {
    if (!selectedOrgId && orgsQuery.data && orgsQuery.data.length > 0) {
      setSelectedOrgId(orgsQuery.data[0].id);
    }
  }, [orgsQuery.data, selectedOrgId]);

  const activeOrg = orgsQuery.data?.find((o) => o.id === selectedOrgId) ?? null;

  const departmentsQuery = useQuery({
    queryKey: ['org-departments', selectedOrgId],
    queryFn: () => orgsApi.listDepartments(selectedOrgId!),
    enabled: Boolean(selectedOrgId),
  });

  const membersQuery = useQuery({
    queryKey: ['org-members', selectedOrgId],
    queryFn: () => orgsApi.listMembers(selectedOrgId!),
    enabled: Boolean(selectedOrgId),
  });

  const rolesQuery = useQuery({
    queryKey: ['org-roles', selectedOrgId],
    queryFn: () => orgsApi.listRoles(selectedOrgId!),
    enabled: Boolean(selectedOrgId),
  });

  const handleCreateOrg = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const created = await orgsApi.create({
        name: orgName,
        dedup_enabled: orgDedup,
        require_mfa_for_members: orgRequireMfa,
      });
      setOrgName('');
      setSelectedOrgId(created.id);
      setNotice(`Organization "${created.name}" created with PostgreSQL RLS tenant isolation.`);
      await queryClient.invalidateQueries({ queryKey: ['organizations'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create organization');
    }
  };

  const handleAcceptInvite = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const joined = await orgsApi.acceptInvitation(acceptToken);
      setAcceptToken('');
      setSelectedOrgId(joined.organization_id);
      setNotice(`Joined organization as ${joined.role_name}.`);
      await queryClient.invalidateQueries({ queryKey: ['organizations'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invitation acceptance failed');
    }
  };

  const handleCreateDept = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedOrgId) return;
    setError(null);
    try {
      await orgsApi.createDepartment(selectedOrgId, {
        name: deptName,
        description: deptDesc || undefined,
      });
      setDeptName('');
      setDeptDesc('');
      setNotice('Department created.');
      await queryClient.invalidateQueries({ queryKey: ['org-departments', selectedOrgId] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create department');
    }
  };

  const handleInviteMember = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedOrgId) return;
    setError(null);
    try {
      const invited = await orgsApi.inviteMember(selectedOrgId, {
        email: inviteEmail,
        role_slug: inviteRole,
        department_id: inviteDeptId || null,
      });
      setInviteEmail('');
      setLastDevInviteToken(invited.dev_invitation_token ?? null);
      setNotice(`Invitation issued for ${invited.invited_email} (${invited.role_name}).`);
      await queryClient.invalidateQueries({ queryKey: ['org-members', selectedOrgId] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to invite member');
    }
  };

  const canManageOrg = activeOrg?.my_permissions.includes('orgs:manage') ?? false;
  const canManageMembers = activeOrg?.my_permissions.includes('orgs:members_manage') ?? false;

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
          Module 2 — Multi-Tenant Organizations &amp; PostgreSQL RLS
        </p>
        <h1 className="text-2xl font-bold">Organizations, Departments &amp; RBAC Governance</h1>
      </div>

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          {notice}
        </div>
      )}
      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Top Row: Create Org & Accept Invitation */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Building2 className="h-4 w-4 text-emerald-400" />
            Register New Organization
          </h2>
          <form onSubmit={handleCreateOrg} className="mt-4 space-y-3">
            <input
              type="text"
              required
              minLength={2}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              placeholder="Organization name (e.g., Acme Cyber Defense)"
              className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 text-sm"
            />
            <div className="flex flex-wrap gap-4 text-xs text-slate-600 dark:text-slate-300">
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={orgDedup}
                  onChange={(e) => setOrgDedup(e.target.checked)}
                />
                Tenant-Isolated Deduplication
              </label>
              <label className="inline-flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={orgRequireMfa}
                  onChange={(e) => setOrgRequireMfa(e.target.checked)}
                />
                Require MFA for All Members
              </label>
            </div>
            <button
              type="submit"
              className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500 transition"
            >
              Create Organization
            </button>
          </form>
        </section>

        <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <MailPlus className="h-4 w-4 text-cyan-400" />
            Accept Organization Invitation
          </h2>
          <form onSubmit={handleAcceptInvite} className="mt-4 space-y-3">
            <input
              type="text"
              required
              value={acceptToken}
              onChange={(e) => setAcceptToken(e.target.value)}
              placeholder="Paste invitation token"
              className="w-full rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3.5 py-2 font-mono text-xs"
            />
            <button
              type="submit"
              className="rounded-xl bg-slate-900 dark:bg-vault-700 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-600 transition"
            >
              Accept &amp; Join Organization
            </button>
          </form>
        </section>
      </div>

      {/* Organization Switcher & Workspace */}
      {orgsQuery.data && orgsQuery.data.length > 0 && activeOrg && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-2">
            {orgsQuery.data.map((org) => (
              <button
                key={org.id}
                type="button"
                onClick={() => setSelectedOrgId(org.id)}
                className={`rounded-xl border px-4 py-2 text-sm font-semibold transition ${
                  org.id === activeOrg.id
                    ? 'border-emerald-500 bg-emerald-500/15 text-emerald-400'
                    : 'border-slate-300 dark:border-vault-700 text-slate-600 dark:text-slate-300'
                }`}
              >
                {org.name}{' '}
                <span className="ml-1 text-xs opacity-75">({org.my_role_slug})</span>
              </button>
            ))}
          </div>

          <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-lg font-bold">{activeOrg.name}</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Slug: <code className="font-mono">{activeOrg.slug}</code> • Quota:{' '}
                  <strong>{formatGiB(activeOrg.storage_quota_bytes)}</strong> • Deduplication:{' '}
                  <strong>{activeOrg.dedup_enabled ? 'Enabled' : 'Disabled'}</strong> • MFA Policy:{' '}
                  <strong>{activeOrg.require_mfa_for_members ? 'Mandatory' : 'Optional'}</strong>
                </p>
              </div>
              {canManageOrg && (
                <button
                  type="button"
                  onClick={async () => {
                    await orgsApi.update(activeOrg.id, {
                      dedup_enabled: !activeOrg.dedup_enabled,
                    });
                    await queryClient.invalidateQueries({ queryKey: ['organizations'] });
                  }}
                  className="rounded-xl border border-slate-300 dark:border-vault-700 px-3 py-1.5 text-xs font-semibold hover:border-emerald-500"
                >
                  Toggle Deduplication
                </button>
              )}
            </div>
          </section>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Departments */}
            <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <FolderTree className="h-4 w-4 text-emerald-400" />
                Departments (RLS-Isolated)
              </h3>
              {canManageOrg && (
                <form onSubmit={handleCreateDept} className="mt-4 flex flex-wrap gap-2">
                  <input
                    type="text"
                    required
                    value={deptName}
                    onChange={(e) => setDeptName(e.target.value)}
                    placeholder="Department name (e.g., Security Ops)"
                    className="flex-1 rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
                  />
                  <input
                    type="text"
                    value={deptDesc}
                    onChange={(e) => setDeptDesc(e.target.value)}
                    placeholder="Description"
                    className="flex-1 rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
                  />
                  <button
                    type="submit"
                    className="rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white"
                  >
                    Add
                  </button>
                </form>
              )}
              <div className="mt-4 divide-y divide-slate-200 dark:divide-vault-700/70">
                {departmentsQuery.data?.length ? (
                  departmentsQuery.data.map((d) => (
                    <div key={d.id} className="flex items-center justify-between py-2.5 text-sm">
                      <div>
                        <div className="font-medium">{d.name}</div>
                        {d.description && (
                          <div className="text-xs text-slate-500">{d.description}</div>
                        )}
                      </div>
                      {canManageOrg && (
                        <button
                          type="button"
                          onClick={async () => {
                            await orgsApi.deleteDepartment(activeOrg.id, d.id);
                            await queryClient.invalidateQueries({
                              queryKey: ['org-departments', activeOrg.id],
                            });
                          }}
                          className="text-rose-400 hover:text-rose-300"
                          aria-label="Delete department"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      )}
                    </div>
                  ))
                ) : (
                  <p className="py-3 text-sm text-slate-500">No departments created yet.</p>
                )}
              </div>
            </section>

            {/* Members */}
            <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
              <h3 className="flex items-center gap-2 text-base font-semibold">
                <Users className="h-4 w-4 text-cyan-400" />
                Members &amp; Invitations
              </h3>
              {canManageMembers && (
                <form onSubmit={handleInviteMember} className="mt-4 space-y-2">
                  <div className="flex flex-wrap gap-2">
                    <input
                      type="email"
                      required
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      placeholder="employee@company.org"
                      className="flex-1 rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
                    />
                    <select
                      value={inviteRole}
                      onChange={(e) => setInviteRole(e.target.value)}
                      className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-xs"
                    >
                      <option value="organization_admin">Organization Admin</option>
                      <option value="backup_admin">Backup Admin</option>
                      <option value="security_admin">Security Admin</option>
                      <option value="auditor">Auditor</option>
                      <option value="individual_user">Member</option>
                    </select>
                    <select
                      value={inviteDeptId}
                      onChange={(e) => setInviteDeptId(e.target.value)}
                      className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-xs"
                    >
                      <option value="">No Department</option>
                      {departmentsQuery.data?.map((d) => (
                        <option key={d.id} value={d.id}>
                          {d.name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="submit"
                      className="rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white"
                    >
                      Invite
                    </button>
                  </div>
                  {lastDevInviteToken && (
                    <div className="rounded-lg bg-slate-950/80 p-2 font-mono text-[11px] text-amber-300 break-all">
                      Dev Invite Token: {lastDevInviteToken}
                    </div>
                  )}
                </form>
              )}

              <div className="mt-4 divide-y divide-slate-200 dark:divide-vault-700/70">
                {membersQuery.data?.map((m) => (
                  <div key={m.id} className="flex items-center justify-between py-2.5 text-xs">
                    <div>
                      <div className="font-semibold text-sm">
                        {m.full_name || m.invited_email}
                      </div>
                      <div className="text-slate-500">
                        {m.invited_email} • {m.role_name}
                        {m.department_name ? ` • ${m.department_name}` : ''} •{' '}
                        <span
                          className={
                            m.status === 'active' ? 'text-emerald-400' : 'text-amber-400'
                          }
                        >
                          {m.status}
                        </span>
                      </div>
                    </div>
                    {canManageMembers && m.role_slug !== 'organization_owner' && (
                      <button
                        type="button"
                        onClick={async () => {
                          await orgsApi.removeMember(activeOrg.id, m.id);
                          await queryClient.invalidateQueries({
                            queryKey: ['org-members', activeOrg.id],
                          });
                        }}
                        className="text-rose-400 hover:underline"
                      >
                        Remove
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </section>
          </div>

          {/* Live RBAC Role-Permission Matrix */}
          <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
            <h3 className="flex items-center gap-2 text-base font-semibold">
              <Shield className="h-4 w-4 text-emerald-400" />
              Active PostgreSQL RBAC Role-Permission Matrix
            </h3>
            <div className="mt-4 grid gap-3 md:grid-cols-2 lg:grid-cols-3">
              {rolesQuery.data?.map((r) => (
                <div
                  key={r.id}
                  className="rounded-xl border border-slate-200 dark:border-vault-700 bg-slate-50 dark:bg-vault-800/60 p-3 text-xs"
                >
                  <div className="font-semibold text-emerald-400">{r.name}</div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {r.permissions.map((p) => (
                      <span
                        key={p}
                        className="rounded bg-slate-200 dark:bg-vault-900 px-1.5 py-0.5 font-mono text-[10px]"
                      >
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
