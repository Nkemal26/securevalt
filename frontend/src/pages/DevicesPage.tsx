import { FormEvent, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, Laptop, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import { bytesToBase64, generateRandomBytes } from '../crypto/zeroKnowledge';
import { devicesApi } from '../services/api';

export function DevicesPage() {
  const queryClient = useQueryClient();
  const [name, setName] = useState('');
  const [osVersion, setOsVersion] = useState('Windows 11 Pro 24H2');
  const [foldersText, setFoldersText] = useState('C:\\Users\\Documents\\Protected');
  const [enrolledToken, setEnrolledToken] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const devicesQuery = useQuery({
    queryKey: ['devices'],
    queryFn: devicesApi.list,
  });

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await devicesApi.register({
        name,
        device_type: 'windows',
        os_version: osVersion,
        agent_version: '0.7.0',
        public_signing_key_ed25519: bytesToBase64(generateRandomBytes(32)),
        public_exchange_key_x25519: bytesToBase64(generateRandomBytes(32)),
        authorized_folders: foldersText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setName('');
      setEnrolledToken(res.device_token);
      setNotice(`Registered Windows endpoint "${res.device.name}".`);
      await queryClient.invalidateQueries({ queryKey: ['devices'] });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-semibold uppercase tracking-wider text-emerald-500">
          Modules 8 &amp; 10 — Authorized Endpoints &amp; Windows Backup Agent
        </p>
        <h1 className="text-2xl font-bold">Device Management &amp; Containment</h1>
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

      {enrolledToken && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
          <div className="font-semibold">Device Enrollment Token (store in Windows DPAPI once):</div>
          <code className="mt-1 block break-all font-mono">{enrolledToken}</code>
        </div>
      )}

      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <Laptop className="h-4 w-4 text-emerald-400" />
          Register Authorized Windows Device
        </h2>
        <form onSubmit={handleRegister} className="mt-4 grid gap-3 md:grid-cols-3">
          <input
            type="text"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Workstation name (e.g., DESKTOP-FIN-01)"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <input
            type="text"
            required
            value={osVersion}
            onChange={(e) => setOsVersion(e.target.value)}
            placeholder="OS version"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <input
            type="text"
            value={foldersText}
            onChange={(e) => setFoldersText(e.target.value)}
            placeholder="Authorized folders (comma-separated)"
            className="rounded-xl border border-slate-300 dark:border-vault-700 bg-slate-50 dark:bg-vault-800 px-3 py-2 text-sm"
          />
          <div className="md:col-span-3">
            <button
              type="submit"
              className="rounded-xl bg-emerald-600 px-4 py-2 text-sm font-semibold text-white hover:bg-emerald-500"
            >
              Enroll Windows Endpoint
            </button>
          </div>
        </form>
      </section>

      <section className="rounded-2xl border border-slate-200 dark:border-vault-700 bg-white dark:bg-vault-900 p-6">
        <h2 className="text-base font-semibold">Registered Devices</h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 dark:border-vault-700 text-slate-500">
              <tr>
                <th className="py-2 pr-4">Device</th>
                <th className="py-2 pr-4">OS / Agent</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Authorized Folders</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/70 dark:divide-vault-700/60">
              {devicesQuery.data?.length ? (
                devicesQuery.data.map((d) => (
                  <tr key={d.id}>
                    <td className="py-3 pr-4 font-semibold">{d.name}</td>
                    <td className="py-3 pr-4">
                      {d.os_version} • v{d.agent?.agent_version ?? '0.7.0'}
                    </td>
                    <td className="py-3 pr-4">
                      <span
                        className={
                          d.status === 'active'
                            ? 'font-semibold text-emerald-400'
                            : d.status === 'isolated'
                              ? 'font-semibold text-amber-400'
                              : 'font-semibold text-rose-400'
                        }
                      >
                        {d.status.toUpperCase()} ({d.agent?.health_status ?? 'unknown'})
                      </span>
                    </td>
                    <td className="py-3 pr-4 font-mono text-[11px]">
                      {d.authorized_folders_json.join(', ') || 'None'}
                    </td>
                    <td className="py-3">
                      <div className="flex flex-wrap gap-2">
                        {d.status === 'active' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await devicesApi.isolate(d.id, 'Manual security containment');
                              await queryClient.invalidateQueries({ queryKey: ['devices'] });
                            }}
                            className="inline-flex items-center gap-1 text-amber-400 hover:underline"
                          >
                            <ShieldAlert className="h-3.5 w-3.5" />
                            Isolate
                          </button>
                        )}
                        {d.status === 'isolated' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await devicesApi.releaseIsolation(d.id);
                              await queryClient.invalidateQueries({ queryKey: ['devices'] });
                            }}
                            className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                            Release
                          </button>
                        )}
                        {d.status !== 'revoked' && (
                          <button
                            type="button"
                            onClick={async () => {
                              await devicesApi.revoke(d.id);
                              await queryClient.invalidateQueries({ queryKey: ['devices'] });
                            }}
                            className="inline-flex items-center gap-1 text-rose-400 hover:underline"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Revoke
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-slate-500">
                    No devices registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
