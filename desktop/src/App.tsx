import { useState } from 'react';

export function DesktopAgentApp() {
  const [apiBase, setApiBase] = useState('http://127.0.0.1:8000/api/v1');
  const [folders, setFolders] = useState<string[]>(['C:\\Users\\Documents\\SecureVaultBackup']);
  const [newFolder, setNewFolder] = useState('');

  return (
    <div style={{ fontFamily: 'system-ui, sans-serif', padding: 24, background: '#0b1120', color: '#e2e8f0', minHeight: '100vh' }}>
      <h1 style={{ fontSize: 22, fontWeight: 700 }}>SecureVault — Windows Desktop Backup Agent (Tauri 2 + Rust)</h1>
      <p style={{ color: '#94a3b8', fontSize: 13 }}>
        Least-privilege endpoint agent: monitors ONLY explicitly authorized folders, compresses and encrypts chunks locally with AES-256-GCM before upload, and persists offline queue items in SQLite.
      </p>
      <div style={{ marginTop: 20 }}>
        <label style={{ display: 'block', fontSize: 12, color: '#94a3b8' }}>Control Plane API URL</label>
        <input
          value={apiBase}
          onChange={(e) => setApiBase(e.target.value)}
          style={{ width: '100%', maxWidth: 480, padding: 8, marginTop: 4, borderRadius: 8, background: '#111a2e', color: '#f8fafc', border: '1px solid #334155' }}
        />
      </div>
      <div style={{ marginTop: 20 }}>
        <h2 style={{ fontSize: 16 }}>Authorized Protected Folders</h2>
        <ul>
          {folders.map((f) => (
            <li key={f} style={{ fontFamily: 'monospace', fontSize: 13, marginTop: 4 }}>{f}</li>
          ))}
        </ul>
        <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
          <input
            value={newFolder}
            onChange={(e) => setNewFolder(e.target.value)}
            placeholder="Add Windows folder path..."
            style={{ width: 360, padding: 8, borderRadius: 8, background: '#111a2e', color: '#f8fafc', border: '1px solid #334155' }}
          />
          <button
            type="button"
            onClick={() => {
              if (newFolder.trim()) {
                setFolders((prev) => [...prev, newFolder.trim()]);
                setNewFolder('');
              }
            }}
            style={{ padding: '8px 14px', borderRadius: 8, background: '#10b981', color: '#fff', border: 'none', fontWeight: 600 }}
          >
            Authorize Folder
          </button>
        </div>
      </div>
    </div>
  );
}

export default DesktopAgentApp;
