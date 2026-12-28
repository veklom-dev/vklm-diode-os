import React, { useMemo, useState } from 'react';
import { CheckCircle2, Download, Key, Lock, LogOut, ShieldCheck, UserCheck, Users } from 'lucide-react';
import { AuditLoggingConfig, BootstrapPayload } from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';

interface SecurityComplianceWorkspaceProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  authToken: string | null;
  onClaimAdmin: (username: string, password: string) => Promise<void>;
  onLogin: (username: string, password: string, totpCode?: string) => Promise<void>;
  onLogout: () => Promise<void>;
  onCreateUser: (username: string, password: string, role: 'admin' | 'operator' | 'auditor') => Promise<void>;
  onBeginMfa: () => Promise<{ secretBase32: string; otpauthUri: string; qrDataUrl: string }>;
  onConfirmMfa: (code: string) => Promise<void>;
  onStoreVaultItem: (input: { label: string; provider: string; clientId: string; clientSecret: string; scopes: string }) => Promise<void>;
  onUpdateLoggingConfig: (patch: Partial<AuditLoggingConfig>) => Promise<void>;
}

export function SecurityComplianceWorkspace({
  data,
  locale,
  authToken,
  onClaimAdmin,
  onLogin,
  onLogout,
  onCreateUser,
  onBeginMfa,
  onConfirmMfa,
  onStoreVaultItem,
  onUpdateLoggingConfig,
}: SecurityComplianceWorkspaceProps) {
  const { security } = data;
  const user = security.authenticatedUser;

  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authStatus, setAuthStatus] = useState<string | null>(null);

  const [mfaEnroll, setMfaEnroll] = useState<{
    secretBase32: string;
    otpauthUri: string;
    qrDataUrl: string;
  } | null>(null);
  const [mfaVerifyInput, setMfaVerifyInput] = useState('');

  const [vaultLabel, setVaultLabel] = useState('Enterprise IdP OAuth2');
  const [vaultProvider, setVaultProvider] = useState('Okta OIDC');
  const [vaultClientId, setVaultClientId] = useState('client_vklm_01');
  const [vaultSecret, setVaultSecret] = useState('');
  const [vaultScopes, setVaultScopes] = useState('diode:read,audit:export');
  const [vaultError, setVaultError] = useState<string | null>(null);

  const [newUser, setNewUser] = useState('');
  const [newPass, setNewPass] = useState('');
  const [newRole, setNewRole] = useState<'operator' | 'auditor' | 'admin'>('auditor');

  const [catFilter, setCatFilter] = useState('all');
  const [sevFilter, setSevFilter] = useState('all');
  const [auditSearch, setAuditSearch] = useState('');

  const filteredAudit = useMemo(() => {
    return security.auditLog.filter((e) => {
      if (catFilter !== 'all' && e.category !== catFilter) return false;
      if (sevFilter !== 'all' && e.severity !== sevFilter) return false;
      if (auditSearch.trim()) {
        const q = auditSearch.toLowerCase();
        const blob = `${e.action} ${e.actor} ${e.outcome} ${JSON.stringify(e.details)}`.toLowerCase();
        if (!blob.includes(q)) return false;
      }
      return true;
    });
  }, [security.auditLog, catFilter, sevFilter, auditSearch]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthStatus(null);
    try {
      if (!security.adminClaimed) {
        await onClaimAdmin(username, password);
        setAuthStatus(
          tx(
            locale,
            'Administrator claimed and authenticated with scrypt hash.',
            'Compte administrateur réclamé et authentifié par hachage scrypt.'
          )
        );
      } else {
        await onLogin(username, password, totpCode || undefined);
        setAuthStatus(
          tx(locale, 'Signed in with in-memory Bearer session.', 'Connecté avec une session Bearer en mémoire vive.')
        );
      }
      setPassword('');
      setTotpCode('');
    } catch (err) {
      setAuthError((err as Error).message);
    }
  };

  const handleStartMfa = async () => {
    setAuthError(null);
    try {
      const res = await onBeginMfa();
      setMfaEnroll(res);
    } catch (err) {
      setAuthError((err as Error).message);
    }
  };

  const handleConfirmMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      await onConfirmMfa(mfaVerifyInput);
      setMfaEnroll(null);
      setMfaVerifyInput('');
      setAuthStatus(
        tx(
          locale,
          'RFC 6238 TOTP Multi-Factor Authentication is now active.',
          'L’authentification multifacteur TOTP RFC 6238 est maintenant active.'
        )
      );
    } catch (err) {
      setAuthError((err as Error).message);
    }
  };

  const handleVaultSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setVaultError(null);
    if (!vaultSecret.trim()) {
      setVaultError(
        tx(
          locale,
          'Client secret is required for AES-256-GCM encryption.',
          'Le secret client est requis pour le chiffrement AES-256-GCM.'
        )
      );
      return;
    }
    try {
      await onStoreVaultItem({
        label: vaultLabel,
        provider: vaultProvider,
        clientId: vaultClientId,
        clientSecret: vaultSecret,
        scopes: vaultScopes,
      });
      setVaultSecret('');
    } catch (err) {
      setVaultError((err as Error).message);
    }
  };

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'scrypt Password KDF · RFC 6238 TOTP MFA · AES-256-GCM OAuth2 Vault · SHA-256 Hash-Chained Audit Log',
              'Dérivation scrypt · AMF TOTP RFC 6238 · Coffre-fort OAuth2 AES-256-GCM · Journal d’audit chaîné SHA-256'
            )}
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            {tx(
              locale,
              'Enterprise Security, RBAC & Encrypted Audit Dashboard',
              'Sécurité d’entreprise, contrôle d’accès (RBAC) et journal d’audit chiffré'
            )}
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <a
            href="/api/v4/compliance/report?format=json"
            download="vklm-compliance-report.json"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{tx(locale, 'Signed Compliance JSON', 'JSON conformité signé')}</span>
          </a>
          <a
            href="/api/v4/compliance/report?format=csv"
            download="vklm-compliance-audit.csv"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>CSV</span>
          </a>
          <a
            href="/api/v4/compliance/report?format=ndjson"
            download="vklm-compliance-siem.ndjson"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>SIEM NDJSON</span>
          </a>
        </div>
      </div>

      {/* Top Grid: Identity + MFA + AES-256-GCM Vault */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
        <section
          aria-label={tx(locale, 'Authentication, RBAC, and TOTP MFA', 'Authentification, RBAC et AMF TOTP')}
          className="xl:col-span-6 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
                <UserCheck className="w-4 h-4 text-blue-600" aria-hidden="true" />
                {!security.adminClaimed
                  ? tx(locale, 'First-Run Administrator Claim', 'Initialisation du compte administrateur')
                  : user
                  ? `${tx(locale, 'Signed In:', 'Connecté :')} ${user.username} (${user.role})`
                  : tx(locale, 'Encrypted Operator / Admin Sign-In', 'Connexion chiffrée opérateur / administrateur')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {!security.adminClaimed
                  ? tx(
                      locale,
                      'Zero hardcoded admin secrets. Claim the initial administrator password (min 8 chars) to lock RBAC controls.',
                      'Aucun secret codé en dur. Définissez le mot de passe administrateur initial (min. 8 caractères) pour verrouiller le RBAC.'
                    )
                  : tx(
                      locale,
                      'Bearer sessions live strictly in React memory (zero localStorage token persistence).',
                      'Les jetons Bearer résident uniquement en mémoire vive (aucun stockage persistant local).'
                    )}
              </p>
            </div>
            {authToken && user && (
              <button
                type="button"
                onClick={onLogout}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer whitespace-nowrap"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{tx(locale, 'Sign Out', 'Se déconnecter')}</span>
              </button>
            )}
          </div>

          {!user ? (
            <form onSubmit={handleAuthSubmit} className="space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="sec-username" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, 'Username', 'Nom d’utilisateur')}
                  </label>
                  <input
                    id="sec-username"
                    type="text"
                    required
                    minLength={3}
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                  />
                </div>
                <div>
                  <label htmlFor="sec-password" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, 'Password (min 8 chars)', 'Mot de passe (min. 8 car.)')}
                  </label>
                  <input
                    id="sec-password"
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                    placeholder="••••••••"
                  />
                </div>
              </div>
              {security.adminClaimed && (
                <div>
                  <label htmlFor="sec-totp" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                    {tx(locale, '6-Digit TOTP Code (if MFA enabled)', 'Code TOTP à 6 chiffres (si AMF activée)')}
                  </label>
                  <input
                    id="sec-totp"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder={tx(locale, 'Optional unless MFA active', 'Facultatif sauf si AMF active')}
                    className="w-full px-3 py-2 text-sm font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                  />
                </div>
              )}
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors cursor-pointer"
              >
                {!security.adminClaimed
                  ? tx(locale, 'Claim Initial Admin Credentials', 'Créer le compte administrateur initial')
                  : tx(locale, 'Sign In', 'Se connecter')}
              </button>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B0F17] space-y-3">
                <div className="flex items-center justify-between">
                  <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    {tx(locale, 'Multi-Factor Authentication (RFC 6238 TOTP)', 'Authentification multifacteur (TOTP RFC 6238)')}
                  </div>
                  <span
                    className={`text-xs font-mono ${
                      user.mfaEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'
                    }`}
                  >
                    {user.mfaEnabled
                      ? tx(locale, 'MFA ENFORCED', 'AMF ACTIVE')
                      : tx(locale, 'Not Enrolled', 'Non configurée')}
                  </span>
                </div>
                {!user.mfaEnabled && !mfaEnroll && (
                  <button
                    type="button"
                    onClick={handleStartMfa}
                    className="px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    {tx(locale, 'Enroll TOTP Authenticator', 'Configurer un authentificateur TOTP')}
                  </button>
                )}
                {mfaEnroll && (
                  <form onSubmit={handleConfirmMfa} className="space-y-3">
                    <div className="flex flex-col sm:flex-row gap-4 items-center">
                      <img
                        src={mfaEnroll.qrDataUrl}
                        alt={tx(locale, 'TOTP Authenticator QR Code', 'Code QR d’authentification TOTP')}
                        className="w-28 h-28 bg-white p-1.5 rounded border border-slate-200 shrink-0 object-contain"
                      />
                      <div className="text-xs space-y-1.5 min-w-0">
                        <p className="text-slate-700 dark:text-slate-300">
                          {tx(
                            locale,
                            'Scan with any RFC 6238 authenticator app (or enter the Base32 secret manually) and confirm with the 6-digit code:',
                            'Numérisez avec une application TOTP RFC 6238 (ou saisissez le secret Base32) puis confirmez avec le code à 6 chiffres :'
                          )}
                        </p>
                        <p className="font-mono text-slate-900 dark:text-slate-100 break-all">
                          Secret: {mfaEnroll.secretBase32}
                        </p>
                      </div>
                    </div>
                    <div className="flex gap-2">
                      <input
                        type="text"
                        inputMode="numeric"
                        maxLength={6}
                        required
                        aria-label={tx(locale, 'Enter 6-digit TOTP verification code', 'Entrez le code TOTP à 6 chiffres')}
                        value={mfaVerifyInput}
                        onChange={(e) => setMfaVerifyInput(e.target.value)}
                        placeholder={tx(locale, '6-digit code', 'Code 6 chiffres')}
                        className="w-36 px-3 py-1.5 text-xs font-mono bg-white dark:bg-[#0F1521] border border-slate-300 dark:border-slate-700 rounded"
                      />
                      <button
                        type="submit"
                        className="px-3 py-1.5 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-700 rounded cursor-pointer"
                      >
                        {tx(locale, 'Verify & Enable MFA', 'Vérifier et activer l’AMF')}
                      </button>
                    </div>
                  </form>
                )}
              </div>

              {user.role === 'admin' && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
                  <div className="text-xs font-medium text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <Users className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                    {tx(locale, 'Provision RBAC Role Account', 'Créer un compte avec rôle RBAC')} ({security.users.length}{' '}
                    {tx(locale, 'active', 'actifs')})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
                    <input
                      type="text"
                      aria-label={tx(locale, 'New user username', 'Nom du nouvel utilisateur')}
                      placeholder={tx(locale, 'username', 'utilisateur')}
                      value={newUser}
                      onChange={(e) => setNewUser(e.target.value)}
                      className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                    />
                    <input
                      type="password"
                      aria-label={tx(locale, 'New user password', 'Mot de passe du nouvel utilisateur')}
                      placeholder={tx(locale, 'password (8+)', 'mot de passe (8+)')}
                      value={newPass}
                      onChange={(e) => setNewPass(e.target.value)}
                      className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                    />
                    <select
                      aria-label={tx(locale, 'New user role', 'Rôle du nouvel utilisateur')}
                      value={newRole}
                      onChange={(e) => setNewRole(e.target.value as 'operator' | 'auditor' | 'admin')}
                      className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded"
                    >
                      <option value="auditor">{tx(locale, 'Auditor (RO)', 'Auditeur (LS)')}</option>
                      <option value="operator">{tx(locale, 'Operator', 'Opérateur')}</option>
                      <option value="admin">{tx(locale, 'Admin', 'Administrateur')}</option>
                    </select>
                    <button
                      type="button"
                      onClick={async () => {
                        setAuthError(null);
                        try {
                          await onCreateUser(newUser, newPass, newRole);
                          setNewUser('');
                          setNewPass('');
                          setAuthStatus(
                            tx(locale, `Provisioned ${newRole} account.`, `Compte ${newRole} créé avec succès.`)
                          );
                        } catch (err) {
                          setAuthError((err as Error).message);
                        }
                      }}
                      className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 rounded cursor-pointer"
                    >
                      {tx(locale, 'Create User', 'Créer')}
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          {authError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {authError}
            </p>
          )}
          {authStatus && (
            <p className="text-xs text-emerald-600 dark:text-emerald-400" role="status">
              {authStatus}
            </p>
          )}
        </section>

        {/* AES-256-GCM Encrypted OAuth2 Credential Vault */}
        <section
          aria-label={tx(locale, 'AES-256-GCM OAuth2 Credential Vault', 'Coffre-fort OAuth2 AES-256-GCM')}
          className="xl:col-span-6 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-6 space-y-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <Key className="w-4 h-4 text-blue-600" aria-hidden="true" />
              {tx(locale, 'OAuth2 AES-256-GCM Encrypted Credential Vault', 'Coffre-fort d’identifiants OAuth2 chiffré AES-256-GCM')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {tx(
                locale,
                'Client secrets are encrypted server-side with unique 96-bit IVs and 128-bit authentication tags. Plaintext secrets are never returned after storage.',
                'Les secrets clients sont chiffrés côté serveur avec des VI uniques de 96 bits et des étiquettes d’authentification de 128 bits. Aucun secret en clair n’est jamais renvoyé.'
              )}
            </p>
          </div>

          <form onSubmit={handleVaultSubmit} className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="v-label" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                  {tx(locale, 'Credential Label', 'Libellé de l’identifiant')}
                </label>
                <input
                  id="v-label"
                  type="text"
                  value={vaultLabel}
                  onChange={(e) => setVaultLabel(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                />
              </div>
              <div>
                <label htmlFor="v-provider" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                  {tx(locale, 'OAuth2 Provider', 'Fournisseur OAuth2')}
                </label>
                <input
                  id="v-provider"
                  type="text"
                  value={vaultProvider}
                  onChange={(e) => setVaultProvider(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                />
              </div>
              <div>
                <label htmlFor="v-cid" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                  {tx(locale, 'Client ID', 'Identifiant client')}
                </label>
                <input
                  id="v-cid"
                  type="text"
                  value={vaultClientId}
                  onChange={(e) => setVaultClientId(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                />
              </div>
              <div>
                <label htmlFor="v-secret" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                  {tx(locale, 'Client Secret (Encrypted via AES-256-GCM)', 'Secret client (Chiffré AES-256-GCM)')}
                </label>
                <input
                  id="v-secret"
                  type="password"
                  value={vaultSecret}
                  onChange={(e) => setVaultSecret(e.target.value)}
                  placeholder={tx(locale, 'Enter secret to seal…', 'Entrez le secret à sceller…')}
                  className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
                />
              </div>
            </div>
            <div>
              <label htmlFor="v-scopes" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                {tx(locale, 'OAuth2 Scopes (comma separated)', 'Portées OAuth2 (séparées par des virgules)')}
              </label>
              <input
                id="v-scopes"
                type="text"
                value={vaultScopes}
                onChange={(e) => setVaultScopes(e.target.value)}
                className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
              />
            </div>
            {vaultError && <p className="text-xs text-red-600 dark:text-red-400">{vaultError}</p>}
            <button
              type="submit"
              disabled={!user || user.role === 'auditor'}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {user
                  ? tx(locale, 'Encrypt & Seal in Vault', 'Chiffrer et sceller dans le coffre-fort')
                  : tx(locale, 'Sign In as Admin/Operator to Seal', 'Connectez-vous (Admin/Opérateur) pour sceller')}
              </span>
            </button>
          </form>

          {security.vaultItems.length > 0 && (
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
              {security.vaultItems.map((item) => (
                <div key={item.id} className="p-3 rounded bg-slate-50 dark:bg-[#0B0F17] text-xs font-mono space-y-0.5">
                  <div className="font-sans font-medium text-slate-900 dark:text-slate-100 flex justify-between">
                    <span>
                      {item.label} ({item.provider})
                    </span>
                    <span className="font-mono text-emerald-600 dark:text-emerald-400">{item.algorithm}</span>
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 truncate">
                    IV: {item.ivHex} · Tag: {item.authTagHex}
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 truncate">
                    {tx(locale, 'Ciphertext:', 'Texte chiffré :')} {item.ciphertextHex}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* RBAC Logging Configuration + Hash-Chained Audit Log */}
      <section
        aria-label={tx(locale, 'Hash-chained tamper-evident audit log', 'Journal d’audit infalsifiable chaîné SHA-256')}
        className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
      >
        <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600" aria-hidden="true" />
              {tx(locale, 'Tamper-Evident SHA-256 Hash-Chained Audit Log', 'Journal d’audit infalsifiable chaîné SHA-256')}
            </h2>
            <p className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {tx(locale, 'Chain Integrity:', 'Intégrité de la chaîne :')}{' '}
              {security.auditChain.intact ? tx(locale, 'INTACT', 'INTACTE') : tx(locale, 'BROKEN', 'ROMPUE')} ·{' '}
              {security.auditChain.checkedEntries} {tx(locale, 'entries', 'entrées')} ·{' '}
              {tx(locale, 'Head', 'Tête')} {security.auditChain.headHash.slice(0, 20)}…
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              aria-label={tx(locale, 'Search audit events', 'Rechercher dans les événements d’audit')}
              placeholder={tx(locale, 'Search actor, action…', 'Rechercher acteur, action…')}
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              className="px-3 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md w-44"
            />
            <select
              aria-label={tx(locale, 'Filter audit category', 'Filtrer par catégorie d’audit')}
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
            >
              <option value="all">{tx(locale, 'All Categories', 'Toutes catégories')}</option>
              <option value="optical">{tx(locale, 'Optical', 'Optique')}</option>
              <option value="virtualdb">VirtualDB</option>
              <option value="bsd_tcp">BSD TCP</option>
              <option value="threat_hunt">{tx(locale, 'Threat Hunt', 'Chasse menaces')}</option>
              <option value="scaling">{tx(locale, 'Scaling', 'Mise à l’échelle')}</option>
              <option value="auth">{tx(locale, 'Auth', 'Authentification')}</option>
              <option value="rbac">RBAC</option>
              <option value="vault">{tx(locale, 'Vault', 'Coffre-fort')}</option>
            </select>
            <select
              aria-label={tx(locale, 'Filter audit severity', 'Filtrer par gravité')}
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="px-2.5 py-1.5 text-xs bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
            >
              <option value="all">{tx(locale, 'All Severities', 'Toutes gravités')}</option>
              <option value="info">Info</option>
              <option value="warning">{tx(locale, 'Warning', 'Avertissement')}</option>
              <option value="critical">{tx(locale, 'Critical', 'Critique')}</option>
            </select>
          </div>
        </div>

        {/* RBAC-Protected Audit Settings Bar */}
        <div className="px-5 py-3 bg-slate-50/70 dark:bg-[#0B0F17]/60 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-4 text-slate-600 dark:text-slate-400">
            <span className="font-medium text-slate-800 dark:text-slate-200">
              {tx(locale, 'Audit Policy (Admin RBAC):', 'Politique d’audit (RBAC Admin) :')}
            </span>
            <span>
              {tx(locale, 'AES-256-GCM Envelopes:', 'Enveloppes AES-256-GCM :')}{' '}
              {security.loggingConfig.encryptEventBodies ? tx(locale, 'On', 'Activé') : tx(locale, 'Off', 'Désactivé')}
            </span>
            <span>
              {tx(locale, 'Retention:', 'Rétention :')} {security.loggingConfig.retentionMaxEntries}{' '}
              {tx(locale, 'events', 'événements')}
            </span>
          </div>
          <button
            type="button"
            disabled={!user || user.role !== 'admin'}
            onClick={() =>
              onUpdateLoggingConfig({
                alertOnReplayAttempt: !security.loggingConfig.alertOnReplayAttempt,
              })
            }
            className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded disabled:opacity-40 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            {tx(locale, 'Replay Alerting:', 'Alerte rejeu :')}{' '}
            {security.loggingConfig.alertOnReplayAttempt
              ? tx(locale, 'Enabled', 'Activé')
              : tx(locale, 'Disabled', 'Désactivé')}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4 font-medium">{tx(locale, 'Seq · Time', 'Séq. · Heure')}</th>
                <th className="py-2.5 px-3 font-medium">{tx(locale, 'Actor · Role', 'Acteur · Rôle')}</th>
                <th className="py-2.5 px-3 font-medium">{tx(locale, 'Action · Category', 'Action · Catégorie')}</th>
                <th className="py-2.5 px-3 font-medium">{tx(locale, 'Outcome', 'Résultat')}</th>
                <th className="py-2.5 px-4 font-medium">{tx(locale, 'SHA-256 Entry Hash', 'Empreinte SHA-256')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredAudit.slice(0, 25).map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    #{entry.seq} · {new Date(entry.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className="font-medium text-slate-900 dark:text-slate-100">{entry.actor}</span>
                    <span className="text-slate-500 dark:text-slate-400"> · {entry.role}</span>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-slate-900 dark:text-slate-100">{entry.action}</div>
                    <div className="text-slate-500 dark:text-slate-400 truncate max-w-md">
                      {entry.category} · {JSON.stringify(entry.details)}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                    <span
                      className={
                        entry.outcome === 'SUCCESS'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : entry.outcome === 'ESTOP_TRIGGERED'
                          ? 'text-red-600 dark:text-red-400 font-semibold'
                          : 'text-amber-600 dark:text-amber-400'
                      }
                    >
                      {entry.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3 text-emerald-600" aria-hidden="true" />
                      {entry.entryHash.slice(0, 18)}…
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
