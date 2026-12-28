import React, { useState } from 'react';
import { CheckCircle2, KeyRound, Lock, RotateCcw, ShieldAlert, ShieldOff, Trash2 } from 'lucide-react';
import { BootstrapPayload, CapabilityLease } from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';

interface VirtualDbWorkspaceProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  activeLease: CapabilityLease | null;
  lastCommitFeedback: { allowed: boolean; code: string; message: string; latencyUs?: number } | null;
  onStageRecord: (key: string, valueJson: string) => Promise<void>;
  onStageDelete: (key: string) => Promise<void>;
  onRollback: () => Promise<void>;
  onMintLease: () => Promise<void>;
  onCommit: (lease: CapabilityLease | null) => Promise<void>;
  onInspectMerkleProof: (key: string) => Promise<void>;
  onTripEstop: (reason: string) => Promise<void>;
  onRekeyEnclave: () => Promise<void>;
  busyAction: string | null;
}

export function VirtualDbWorkspace({
  data,
  locale,
  activeLease,
  lastCommitFeedback,
  onStageRecord,
  onStageDelete,
  onRollback,
  onMintLease,
  onCommit,
  onInspectMerkleProof,
  onTripEstop,
  onRekeyEnclave,
  busyAction,
}: VirtualDbWorkspaceProps) {
  const { virtualDb, vchip } = data;
  const [newKey, setNewKey] = useState('speculative/agent_tx_01');
  const [newValue, setNewValue] = useState('{"amountUsd": 4500, "initiator": "autonomous-agent"}');
  const [formError, setFormError] = useState<string | null>(null);

  const handleStage = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKey.trim()) {
      setFormError(tx(locale, 'Record key is required.', 'La clé d’enregistrement est requise.'));
      return;
    }
    try {
      JSON.parse(newValue);
    } catch {
      setFormError(tx(locale, 'Value must be valid JSON.', 'La valeur doit être un objet JSON valide.'));
      return;
    }
    setFormError(null);
    await onStageRecord(newKey.trim(), newValue);
  };

  const pendingDeltaCount = virtualDb.insertsCount + virtualDb.updatesCount + virtualDb.tombstonesCount;

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              'Copy-on-Write Three-Bucket RAM Hypervisor · SHA-256 Sparse Merkle State Root · Law 0 Reference Monitor',
              'Hyperviseur RAM copie-sur-écriture à trois compartiments · Racine d’état Merkle SHA-256 · Moniteur de référence Loi 0'
            )}
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            {tx(locale, 'VirtualDB Volatile Memory & V-Chip Enclave', 'Mémoire volatile VirtualDB et enclave V-Chip')}
          </h1>
        </div>
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={pendingDeltaCount === 0 || busyAction === 'rollback'}
            onClick={onRollback}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {tx(locale, 'Instant O(1) Rollback', 'Rétrogradation O(1)')} ({pendingDeltaCount})
            </span>
          </button>
        </div>
      </div>

      {/* Three-Bucket RAM & Disk Zero-Mutation Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-5 border border-slate-200 dark:border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 bg-white dark:bg-[#0F1521]">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Physical Disk Mutated', 'Disque physique modifié')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
            {virtualDb.physicalDiskBytesMutated} {tx(locale, 'B', 'o')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'Immutable host drives', 'Disques hôtes immuables')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Base Snapshot (RO)', 'Instantané de base (LS)')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-slate-900 dark:text-slate-50 mt-1">
            {virtualDb.baseCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'Committed projection', 'Projection validée')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Bucket 1 · Inserts', 'Compartiment 1 · Ajouts')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-blue-600 dark:text-blue-400 mt-1">
            +{virtualDb.insertsCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'Ephemeral RAM', 'RAM éphémère')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Bucket 2 · Updates', 'Compartiment 2 · Màj')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-amber-600 dark:text-amber-400 mt-1">
            ~{virtualDb.updatesCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'CoW diff pages', 'Pages différentielles CoW')}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Bucket 3 · Tombstones', 'Compartiment 3 · Suppr.')}
          </div>
          <div className="font-mono text-xl font-semibold tabular-nums text-red-600 dark:text-red-400 mt-1">
            -{virtualDb.tombstonesCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {tx(locale, 'Logical delete overlay', 'Couche de suppression logique')}
          </div>
        </div>
      </div>

      {/* Split: Law 0 Reference Monitor + V-Chip Hardware Enclave */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
        <section
          aria-label={tx(locale, 'Law 0 Reference Monitor', 'Moniteur de référence Loi 0')}
          className="xl:col-span-7 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-6 space-y-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <Lock className="w-4 h-4 text-blue-600" aria-hidden="true" />
              {tx(
                locale,
                'Law 0 Reference Monitor — Single-Use CapabilityLease Gate',
                'Moniteur de référence Loi 0 — Porte de bail de capacité à usage unique'
              )}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              {tx(
                locale,
                'Possessing reassembled 1,460-byte payloads in VirtualDB RAM grants zero write authority until an Ed25519-signed V-Chip CapabilityLease is verified and its monotonic epoch is burned.',
                'Posséder les trames réassemblées de 1 460 octets en RAM VirtualDB n’accorde aucun droit d’écriture tant qu’un bail de capacité signé Ed25519 par V-Chip n’est pas vérifié et consommé.'
              )}
            </p>
          </div>

          <div className="p-3.5 rounded-md bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 space-y-2 font-mono text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">
                {tx(locale, 'Projected Merkle Root:', 'Racine Merkle projetée :')}
              </span>
              <span className="text-slate-900 dark:text-slate-100 truncate">{virtualDb.stateRoot}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">
                {tx(locale, 'Committed Base Root:', 'Racine de base validée :')}
              </span>
              <span className="text-slate-700 dark:text-slate-300 truncate">{virtualDb.baseRoot}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-500 dark:text-slate-400">
                {tx(locale, 'Last Burned Epoch:', 'Dernière époque consommée :')}
              </span>
              <span className="text-slate-900 dark:text-slate-100">
                {tx(locale, 'Epoch', 'Époque')} #{virtualDb.lastBurnedEpoch} ({virtualDb.burnedLeaseIds.length}{' '}
                {tx(locale, 'leases burned', 'baux consommés')})
              </span>
            </div>
          </div>

          {/* Interactive Law 0 Actions */}
          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              onClick={() => onCommit(null)}
              disabled={busyAction === 'commit'}
              className="px-3.5 py-2 text-xs font-medium text-amber-800 dark:text-amber-300 border border-amber-300 dark:border-amber-800 rounded-md hover:bg-amber-50 dark:hover:bg-amber-950/30 transition-colors cursor-pointer"
            >
              {tx(locale, 'Attempt Commit Without Lease', 'Tenter une validation sans bail')}
            </button>
            <button
              type="button"
              onClick={onMintLease}
              disabled={busyAction === 'lease' || vchip.estopLatched}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                {busyAction === 'lease'
                  ? tx(locale, 'Signing Lease…', 'Signature du bail…')
                  : tx(locale, 'Mint V-Chip CapabilityLease', 'Émettre un bail de capacité V-Chip')}
              </span>
            </button>
            <button
              type="button"
              onClick={() => onCommit(activeLease)}
              disabled={!activeLease || busyAction === 'commit'}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-emerald-600 hover:bg-emerald-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tx(locale, 'Commit With Active Lease', 'Valider avec le bail actif')}</span>
            </button>
          </div>

          {activeLease && (
            <div className="p-3.5 rounded-md border border-blue-200 dark:border-blue-900 bg-blue-50/50 dark:bg-blue-950/20 text-xs font-mono space-y-1">
              <div className="font-sans font-medium text-blue-900 dark:text-blue-200">
                {tx(
                  locale,
                  'Active Signed CapabilityLease (Click Commit twice to prove DENY_REPLAYED_OPERATION)',
                  'Bail de capacité signé actif (cliquez deux fois sur Valider pour prouver DENY_REPLAYED_OPERATION)'
                )}
              </div>
              <div className="text-slate-700 dark:text-slate-300">
                ID: {activeLease.leaseId} · {tx(locale, 'Epoch', 'Époque')} #{activeLease.epoch} ·{' '}
                {tx(locale, 'Scope', 'Portée')}: {activeLease.scope}
              </div>
              <div className="text-slate-500 dark:text-slate-400 truncate">
                Sig Ed25519: {activeLease.signatureHex}
              </div>
            </div>
          )}

          {lastCommitFeedback && (
            <div
              role="status"
              className={`p-3.5 rounded-md border text-xs ${
                lastCommitFeedback.allowed
                  ? 'border-emerald-300 dark:border-emerald-900 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-200'
                  : 'border-red-300 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-red-800 dark:text-red-200'
              }`}
            >
              <div className="font-mono font-semibold">
                {lastCommitFeedback.code}{' '}
                {lastCommitFeedback.latencyUs !== undefined ? `· ${lastCommitFeedback.latencyUs} µs` : ''}
              </div>
              <p className="mt-1">{lastCommitFeedback.message}</p>
            </div>
          )}
        </section>

        {/* V-Chip Hardware Enclave Control Panel */}
        <section
          aria-label={tx(locale, 'V-Chip hardware enclave', 'Enclave matérielle V-Chip')}
          className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-6 space-y-5"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50">
                {tx(locale, 'V-Chip Silicon Root of Trust', 'Racine de confiance silicium V-Chip')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {tx(
                  locale,
                  'Volatile RAM Ed25519 signing enclave · Monotonic eFuse CR1 · Optocoupled Master ESTOP',
                  'Enclave de signature Ed25519 en RAM volatile · eFuse monotone CR1 · ESTOP maître optocouplé'
                )}
              </p>
            </div>
            <span
              className={`text-xs font-mono font-semibold whitespace-nowrap ${
                vchip.estopLatched ? 'text-red-600 dark:text-red-400' : 'text-emerald-600 dark:text-emerald-400'
              }`}
            >
              {vchip.estopLatched
                ? tx(locale, 'ESTOP LATCHED', 'ESTOP VERROUILLÉ')
                : tx(locale, 'ENCLAVE ACTIVE', 'ENCLAVE ACTIVE')}
            </span>
          </div>

          <dl className="grid grid-cols-2 gap-3 text-xs font-mono border-y border-slate-200 dark:border-slate-800 py-4">
            <div>
              <dt className="font-sans text-slate-500 dark:text-slate-400">
                {tx(locale, 'Enclave ID', 'ID de l’enclave')}
              </dt>
              <dd className="text-slate-900 dark:text-slate-100 mt-0.5">{vchip.enclaveId}</dd>
            </div>
            <div>
              <dt className="font-sans text-slate-500 dark:text-slate-400">
                {tx(locale, 'Monotonic CR1', 'CR1 monotone')}
              </dt>
              <dd className="text-slate-900 dark:text-slate-100 mt-0.5 tabular-nums">
                {tx(locale, 'Epoch', 'Époque')} #{vchip.monotonicEpoch}
              </dd>
            </div>
            <div>
              <dt className="font-sans text-slate-500 dark:text-slate-400">
                {tx(locale, 'PUF Fingerprint', 'Empreinte PUF')}
              </dt>
              <dd className="text-slate-900 dark:text-slate-100 mt-0.5 truncate">{vchip.pufFingerprint}</dd>
            </div>
            <div>
              <dt className="font-sans text-slate-500 dark:text-slate-400">
                {tx(locale, 'Key Handle', 'Support de clé')}
              </dt>
              <dd className="text-slate-900 dark:text-slate-100 mt-0.5">
                {vchip.keyZeroized
                  ? tx(locale, 'ZEROIZED (0x00)', 'EFFACÉE (0x00)')
                  : tx(locale, 'Volatile RAM', 'RAM volatile')}
              </dd>
            </div>
            <div className="col-span-2">
              <dt className="font-sans text-slate-500 dark:text-slate-400">
                {tx(locale, 'Ed25519 Public Key (32 B)', 'Clé publique Ed25519 (32 o)')}
              </dt>
              <dd className="text-slate-700 dark:text-slate-300 mt-0.5 break-all">{vchip.publicKeyHex}</dd>
            </div>
          </dl>

          {vchip.estopLatched && (
            <div className="p-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-900 text-xs text-red-700 dark:text-red-300 space-y-1">
              <div className="font-semibold flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                {tx(locale, 'Zeroized in', 'Effacé en')} {vchip.estopZeroizeLatencyUs} µs
              </div>
              <p>{vchip.estopReason}</p>
            </div>
          )}

          <div className="flex flex-wrap gap-2.5">
            <button
              type="button"
              disabled={vchip.estopLatched || busyAction === 'estop'}
              onClick={() => onTripEstop('Manual Physical Master ESTOP triggered from VirtualDB workspace')}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-red-600 hover:bg-red-700 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
            >
              <ShieldOff className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{tx(locale, 'Trip Master ESTOP', 'Déclencher l’ESTOP maître')}</span>
            </button>
            <button
              type="button"
              disabled={busyAction === 'rekey'}
              onClick={onRekeyEnclave}
              className="flex-1 px-3.5 py-2 text-xs font-medium text-slate-800 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
            >
              {busyAction === 'rekey'
                ? tx(locale, 'Re-Keying…', 'Régénération…')
                : tx(locale, 'Hardware Re-Key Ceremony', 'Cérémonie de régénération')}
            </button>
          </div>
        </section>
      </div>

      {/* Speculative Write Stager + Projected Records Table */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
        <form
          onSubmit={handleStage}
          className="xl:col-span-4 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-4"
        >
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
            {tx(locale, 'Stage Speculative RAM Mutation', 'Préparer une écriture spéculative en RAM')}
          </h3>
          <div>
            <label htmlFor="vdb-key" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
              {tx(locale, 'Record Key', 'Clé d’enregistrement')}
            </label>
            <input
              id="vdb-key"
              type="text"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
            />
          </div>
          <div>
            <label htmlFor="vdb-val" className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
              {tx(locale, 'JSON Value', 'Valeur JSON')}
            </label>
            <textarea
              id="vdb-val"
              rows={4}
              value={newValue}
              onChange={(e) => setNewValue(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md"
            />
          </div>
          {formError && <p className="text-xs text-red-600 dark:text-red-400">{formError}</p>}
          <button
            type="submit"
            disabled={busyAction === 'stage'}
            className="w-full py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 rounded-md transition-colors cursor-pointer"
          >
            {tx(locale, 'Stage Into Ephemeral RAM Bucket', 'Déposer dans le compartiment RAM éphémère')}
          </button>
        </form>

        <section
          aria-label={tx(locale, 'Projected VirtualDB records', 'Enregistrements projetés VirtualDB')}
          className="xl:col-span-8 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] overflow-hidden"
        >
          <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-50">
              {tx(locale, 'Live Projected State', 'État projeté en direct')} ({virtualDb.records.length}{' '}
              {tx(locale, 'keys', 'clés')})
            </h3>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {tx(
                locale,
                'Click Merkle Proof to open nested SHA-256 branch drawer',
                'Cliquez sur Preuve Merkle pour ouvrir le tiroir de branche SHA-256'
              )}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 font-medium">{tx(locale, 'Key', 'Clé')}</th>
                  <th className="py-2.5 px-3 font-medium">{tx(locale, 'Bucket', 'Compartiment')}</th>
                  <th className="py-2.5 px-3 font-medium">{tx(locale, 'Value Preview', 'Aperçu de la valeur')}</th>
                  <th className="py-2.5 px-4 text-right font-medium">{tx(locale, 'Actions', 'Actions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {virtualDb.records.map((rec) => (
                  <tr key={rec.key} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2.5 px-4 font-mono text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {rec.key}
                    </td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      <span
                        className={
                          rec.bucket === 'insert'
                            ? 'text-blue-600 dark:text-blue-400'
                            : rec.bucket === 'update'
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }
                      >
                        {rec.bucket} · E#{rec.epoch}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-300 max-w-xs truncate">
                      {JSON.stringify(rec.value)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onInspectMerkleProof(rec.key)}
                          className="px-2 py-1 text-xs font-medium text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-800 rounded hover:bg-blue-50 dark:hover:bg-blue-950/40 cursor-pointer"
                        >
                          {tx(locale, 'Merkle Proof', 'Preuve Merkle')}
                        </button>
                        <button
                          type="button"
                          aria-label={`${tx(locale, 'Stage tombstone delete for', 'Préparer la suppression de')} ${rec.key}`}
                          onClick={() => onStageDelete(rec.key)}
                          className="p-1 text-slate-500 hover:text-red-600 dark:hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
