import React, { useState } from 'react';
import { Code2, Play, Sparkles, Terminal } from 'lucide-react';
import { BootstrapPayload } from '../types/system';
import { LocaleCode, tx } from '../utils/i18n';

interface GraphQlMcpWorkspaceProps {
  data: BootstrapPayload;
  locale: LocaleCode;
  onExecuteGraphQl: (query: string) => Promise<{
    data: unknown;
    errors?: Array<{ message: string }>;
    metrics: {
      executionLatencyUs: number;
      rawUnfilteredBytes: number;
      graphqlResponseBytes: number;
      tokenReductionPct: number;
      allocatedMcpThreads: number;
    };
  }>;
  onCompileGraphQlWithAi: (intent: string) => Promise<{
    compiled: { graphqlQuery: string; explanation: string; modelUsed: string; thinkingLevel: string; latencyMs: number };
    execution: {
      data: unknown;
      errors?: Array<{ message: string }>;
      metrics: {
        executionLatencyUs: number;
        rawUnfilteredBytes: number;
        graphqlResponseBytes: number;
        tokenReductionPct: number;
        allocatedMcpThreads: number;
      };
    };
  }>;
  onInvokeMcpTool: (toolName: string, args: Record<string, unknown>) => Promise<unknown>;
}

const PRESET_QUERIES = [
  {
    en: 'Inspect Stream & MSS',
    fr: 'Inspecter le flux et MSS',
    query: `query InspectBdsStream {
  bdsStream(id: "stream_alpha_01") {
    streamId
    isComplete
    receivedPackets
    totalExpectedPackets
    reassembledByteSize
    tcpMssEfficiencyPct
    allSignaturesValid
  }
}`,
  },
  {
    en: 'Verified Packet Headers',
    fr: 'En-têtes vérifiés',
    query: `query VerifiedHeaders {
  packets {
    id
    streamId
    epoch
    sequence
    crc32cValid
    signatureValid
    entropyBitsPerByte
    threatClassification
  }
}`,
  },
  {
    en: 'VirtualDB + V-Chip State',
    fr: 'État VirtualDB + V-Chip',
    query: `query EnclaveProjection {
  virtualDb {
    stateRoot
    physicalDiskBytesMutated
    insertsCount
    updatesCount
    lastBurnedEpoch
  }
  vchip {
    enclaveId
    monotonicEpoch
    estopLatched
    keyZeroized
  }
}`,
  },
];

export function GraphQlMcpWorkspace({
  data,
  locale,
  onExecuteGraphQl,
  onCompileGraphQlWithAi,
  onInvokeMcpTool,
}: GraphQlMcpWorkspaceProps) {
  const [queryText, setQueryText] = useState(PRESET_QUERIES[0].query);
  const [gqlResult, setGqlResult] = useState<Awaited<ReturnType<typeof onExecuteGraphQl>> | null>(null);
  const [gqlError, setGqlError] = useState<string | null>(null);
  const [runningGql, setRunningGql] = useState(false);

  const [nlIntent, setNlIntent] = useState('Show whether stream_alpha_01 is complete and if V-Chip ESTOP is latched.');
  const [aiCompileMeta, setAiCompileMeta] = useState<string | null>(null);
  const [compilingAi, setCompilingAi] = useState(false);

  const [selectedTool, setSelectedTool] = useState('bds_reassemble_stream');
  const [toolArgsText, setToolArgsText] = useState(JSON.stringify({ streamId: 'stream_alpha_01' }, null, 2));
  const [mcpResponse, setMcpResponse] = useState<string | null>(null);
  const [mcpRunning, setMcpRunning] = useState(false);

  const handleRunGraphQl = async () => {
    setRunningGql(true);
    setGqlError(null);
    try {
      const res = await onExecuteGraphQl(queryText);
      setGqlResult(res);
    } catch (err) {
      setGqlError((err as Error).message);
    } finally {
      setRunningGql(false);
    }
  };

  const handleAiCompile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nlIntent.trim()) return;
    setCompilingAi(true);
    setGqlError(null);
    setAiCompileMeta(null);
    try {
      const res = await onCompileGraphQlWithAi(nlIntent.trim());
      setQueryText(res.compiled.graphqlQuery);
      setGqlResult(res.execution);
      setAiCompileMeta(
        `${res.compiled.modelUsed} (${res.compiled.thinkingLevel} · ${res.compiled.latencyMs} ms): ${res.compiled.explanation}`
      );
    } catch (err) {
      setGqlError((err as Error).message);
    } finally {
      setCompilingAi(false);
    }
  };

  const handleSelectTool = (name: string) => {
    setSelectedTool(name);
    const firstPktId = data.packets[0]?.id ?? 'pkt_1_1';
    if (name === 'bds_reassemble_stream') {
      setToolArgsText(JSON.stringify({ streamId: 'stream_alpha_01' }, null, 2));
    } else if (name === 'bds_transmit_tcp') {
      setToolArgsText(JSON.stringify({ packetId: firstPktId, targetHost: '127.0.0.1' }, null, 2));
    } else if (name === 'bds_query_graphql') {
      setToolArgsText(JSON.stringify({ query: '{ virtualDb { stateRoot physicalDiskBytesMutated } }' }, null, 2));
    } else if (name === 'bds_index_qr_packet') {
      setToolArgsText(
        JSON.stringify(
          { streamId: 'stream_mcp_ingest', raw1460BytesBase64: data.packets[0]?.rawBase64 ?? '' },
          null,
          2
        )
      );
    } else {
      setToolArgsText(
        JSON.stringify(
          {
            lease: {
              leaseId: 'lease_sample',
              epoch: data.vchip.monotonicEpoch,
              scope: 'vdb:commit',
              targetKey: '*',
              issuedAt: new Date().toISOString(),
              expiresAt: new Date(Date.now() + 60000).toISOString(),
              enclavePublicKeyHex: data.vchip.publicKeyHex,
              signatureHex: '00'.repeat(64),
            },
          },
          null,
          2
        )
      );
    }
  };

  const handleInvokeTool = async () => {
    setMcpRunning(true);
    setMcpResponse(null);
    try {
      const parsedArgs = JSON.parse(toolArgsText) as Record<string, unknown>;
      const res = await onInvokeMcpTool(selectedTool, parsedArgs);
      setMcpResponse(JSON.stringify(res, null, 2));
    } catch (err) {
      setMcpResponse(JSON.stringify({ error: (err as Error).message }, null, 2));
    } finally {
      setMcpRunning(false);
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {tx(
              locale,
              `Declarative In-RAM Filtering · JSON-RPC 2.0 MCP Server · ${data.telemetry.latest.allocatedMcpThreads} Active Worker Threads`,
              `Filtrage déclaratif en RAM · Serveur MCP JSON-RPC 2.0 · ${data.telemetry.latest.allocatedMcpThreads} fils de travail actifs`
            )}
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
            {tx(locale, 'GraphQL MCPApp & Low-Latency Query Compiler', 'GraphQL MCPApp et compilateur de requêtes à faible latence')}
          </h1>
        </div>
      </div>

      {/* Gemini Low-Latency Natural Language -> Minimal GraphQL Compiler */}
      <form
        onSubmit={handleAiCompile}
        className="border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="ai-gql-intent"
            className="text-sm font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2"
          >
            <Sparkles className="w-4 h-4 text-blue-600" aria-hidden="true" />
            {tx(
              locale,
              'Low-Latency GraphQL Intent Compiler (Gemini 4 Hydrogen · LOW Thinking)',
              'Compilateur d’intention GraphQL faible latence (Gemini 4 Hydrogen · Réflexion LOW)'
            )}
          </label>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {tx(locale, 'Compiles intent to minimal fields & executes live', 'Compile vers des champs minimaux et exécute en direct')}
          </span>
        </div>
        <div className="flex flex-col sm:flex-row gap-2.5">
          <input
            id="ai-gql-intent"
            type="text"
            value={nlIntent}
            onChange={(e) => setNlIntent(e.target.value)}
            className="flex-1 px-3 py-2 text-sm bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
            placeholder={tx(
              locale,
              'Ask a question about live streams, signatures, or VirtualDB state…',
              'Posez une question sur les flux, les signatures ou l’état de VirtualDB…'
            )}
          />
          <button
            type="submit"
            disabled={compilingAi}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {compilingAi
                ? tx(locale, 'Compiling & Running…', 'Compilation et exécution…')
                : tx(locale, 'Compile & Execute', 'Compiler et exécuter')}
            </span>
          </button>
        </div>
        {aiCompileMeta && <p className="text-xs font-mono text-blue-700 dark:text-blue-300">{aiCompileMeta}</p>}
      </form>

      {/* Main Split: Live GraphQL Engine + MCP JSON-RPC 2.0 Tool Invoker */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-8">
        <section
          aria-label={tx(locale, 'Live GraphQL query runner', 'Moteur d’exécution GraphQL en direct')}
          className="xl:col-span-6 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <Code2 className="w-4 h-4 text-slate-500" aria-hidden="true" />
              {tx(locale, 'Live GraphQL Execution Engine', 'Moteur d’exécution GraphQL en direct')}
            </h2>
            <div className="flex flex-wrap gap-1.5">
              {PRESET_QUERIES.map((preset) => (
                <button
                  key={preset.en}
                  type="button"
                  onClick={() => setQueryText(preset.query)}
                  className="px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {tx(locale, preset.en, preset.fr)}
                </button>
              ))}
            </div>
          </div>

          <textarea
            aria-label={tx(locale, 'GraphQL query editor', 'Éditeur de requête GraphQL')}
            rows={10}
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            className="w-full p-3 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
          />

          <button
            type="button"
            disabled={runningGql}
            onClick={handleRunGraphQl}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 rounded-md transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {runningGql
                ? tx(locale, 'Executing GraphQL…', 'Exécution GraphQL…')
                : tx(locale, 'Execute Live GraphQL Query', 'Exécuter la requête GraphQL')}
            </span>
          </button>

          {gqlError && (
            <p className="text-xs text-red-600 dark:text-red-400" role="alert">
              {gqlError}
            </p>
          )}

          {gqlResult && (
            <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div className="grid grid-cols-3 gap-3 text-xs font-mono tabular-nums">
                <div>
                  <span className="text-slate-500 dark:text-slate-400 block font-sans">
                    {tx(locale, 'Token / Byte Savings', 'Économie jetons / octets')}
                  </span>
                  <span className="text-emerald-600 dark:text-emerald-400 font-semibold text-sm">
                    {gqlResult.metrics.tokenReductionPct}% {tx(locale, 'reduced', 'réduit')}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400 block font-sans">
                    {tx(locale, 'Filtered Output', 'Sortie filtrée')}
                  </span>
                  <span className="text-slate-900 dark:text-slate-100 font-semibold text-sm">
                    {gqlResult.metrics.graphqlResponseBytes} B / {gqlResult.metrics.rawUnfilteredBytes} B
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400 block font-sans">
                    {tx(locale, 'Resolver Latency', 'Latence résolveur')}
                  </span>
                  <span className="text-slate-900 dark:text-slate-100 font-semibold text-sm">
                    {gqlResult.metrics.executionLatencyUs} µs
                  </span>
                </div>
              </div>
              <pre className="p-3 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto max-h-64 text-slate-800 dark:text-slate-200">
                {JSON.stringify(gqlResult.errors ? { errors: gqlResult.errors } : gqlResult.data, null, 2)}
              </pre>
            </div>
          )}
        </section>

        <section
          aria-label={tx(locale, 'MCP JSON-RPC 2.0 Tool Invoker', 'Répartiteur d’outils MCP JSON-RPC 2.0')}
          className="xl:col-span-6 border border-slate-200 dark:border-slate-800 rounded-lg bg-white dark:bg-[#0F1521] p-5 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-50 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-slate-500" aria-hidden="true" />
              {tx(
                locale,
                'MCP JSON-RPC 2.0 Tool Dispatcher (5 Registered Tools)',
                'Répartiteur d’outils MCP JSON-RPC 2.0 (5 outils inscrits)'
              )}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {tx(
                locale,
                'Invoke any Model Context Protocol tool directly against /api/v4/mcp/call.',
                'Appelez directement n’importe quel outil du protocole MCP sur /api/v4/mcp/call.'
              )}
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {data.mcpTools.map((tool) => (
              <button
                key={tool.name}
                type="button"
                onClick={() => handleSelectTool(tool.name)}
                className={`px-2.5 py-1.5 text-xs font-mono rounded-md border transition-colors cursor-pointer ${
                  selectedTool === tool.name
                    ? 'bg-blue-600 text-white border-blue-600'
                    : 'text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                }`}
              >
                {tool.name}
              </button>
            ))}
          </div>

          <p className="text-xs text-slate-600 dark:text-slate-400">
            {data.mcpTools.find((t) => t.name === selectedTool)?.description}
          </p>

          <div>
            <label htmlFor="mcp-args" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {tx(locale, 'JSON-RPC 2.0 Arguments', 'Arguments JSON-RPC 2.0')}
            </label>
            <textarea
              id="mcp-args"
              rows={7}
              value={toolArgsText}
              onChange={(e) => setToolArgsText(e.target.value)}
              className="w-full p-3 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
            />
          </div>

          <button
            type="button"
            disabled={mcpRunning}
            onClick={handleInvokeTool}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 rounded-md transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>
              {mcpRunning
                ? tx(locale, 'Dispatching JSON-RPC…', 'Envoi JSON-RPC…')
                : `${tx(locale, 'Invoke', 'Exécuter')} ${selectedTool}`}
            </span>
          </button>

          {mcpResponse && (
            <pre className="p-3 text-xs font-mono bg-slate-50 dark:bg-[#0B0F17] border border-slate-200 dark:border-slate-800 rounded-md overflow-x-auto max-h-64 text-slate-800 dark:text-slate-200">
              {mcpResponse}
            </pre>
          )}
        </section>
      </div>
    </div>
  );
}
