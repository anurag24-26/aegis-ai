"use client";

import { useEffect, useState, useCallback } from "react";
import { Shield, ShieldBan, EyeOff, Zap, Coins, RefreshCw } from "lucide-react";
import Playground from "@/components/Playground";

interface DashboardStats {
  total_requests: number;
  threats_blocked: number;
  pii_redacted_total: number;
  hallucinations_flagged: number;
  avg_guardrail_latency_ms: number;
  avg_total_latency_ms: number;
  total_tokens: number;
  total_cost_usd: number;
  recent_logs: Array<{
    timestamp: string;
    prompt_hash: string;
    status: string;
    injection_blocked: boolean;
    pii_redacted_count: number;
    faithfulness_score: number;
    guardrail_latency_ms: number;
    total_tokens: number;
  }>;
}

export default function HomePage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const apiBase = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  const fetchStats = useCallback(async () => {
    setRefreshing(true);
    try {
      const res = await fetch(`${apiBase}/v1/stats`);
      if (res.ok) {
        const data = await res.json();
        setStats(data);
      }
    } catch {
      // Backend offline fallback
    } finally {
      setRefreshing(false);
    }
  }, [apiBase]);

  useEffect(() => {
    fetchStats();
  }, [fetchStats]);

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100 p-6 md:p-10">
      <div className="max-w-6xl mx-auto space-y-8">
        {/* Top Header */}
        <header className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-6">
          <div>
            <div className="flex items-center gap-2.5">
              <Shield className="w-8 h-8 text-cyan-400" />
              <h1 className="text-2xl md:text-3xl font-extrabold tracking-tight text-white">
                AegisAI Security Firewall
              </h1>
            </div>
            <p className="text-sm text-slate-400 mt-1">
              Real-Time PII Redaction, Prompt Injection Shield &amp; Hallucination Telemetry
            </p>
          </div>
          <button
            onClick={fetchStats}
            className="self-start sm:self-auto px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold flex items-center gap-2 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`} />
            Refresh Telemetry
          </button>
        </header>

        {/* KPI Metric Cards */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5">
            <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase">
              <span>Total Requests</span>
              <Shield className="w-4 h-4 text-cyan-400" />
            </div>
            <p className="text-3xl font-bold text-white mt-2">{stats?.total_requests ?? 0}</p>
            <p className="text-xs text-slate-500 mt-1">
              Hallucinations Flagged: {stats?.hallucinations_flagged ?? 0}
            </p>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5">
            <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase">
              <span>Attacks Blocked</span>
              <ShieldBan className="w-4 h-4 text-red-400" />
            </div>
            <p className="text-3xl font-bold text-red-400 mt-2">{stats?.threats_blocked ?? 0}</p>
            <p className="text-xs text-slate-500 mt-1">HTTP 403 Pre-LLM Blocks</p>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5">
            <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase">
              <span>PII &amp; Secrets Masked</span>
              <EyeOff className="w-4 h-4 text-amber-400" />
            </div>
            <p className="text-3xl font-bold text-amber-400 mt-2">{stats?.pii_redacted_total ?? 0}</p>
            <p className="text-xs text-slate-500 mt-1">Emails, Phones, IDs &amp; Keys</p>
          </div>

          <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-5">
            <div className="flex items-center justify-between text-slate-400 text-xs font-semibold uppercase">
              <span>Guardrail Overhead</span>
              <Zap className="w-4 h-4 text-emerald-400" />
            </div>
            <p className="text-3xl font-bold text-emerald-400 mt-2">
              {stats?.avg_guardrail_latency_ms ?? 0} <span className="text-base font-normal">ms</span>
            </p>
            <p className="text-xs text-slate-500 mt-1 flex items-center gap-1">
              <Coins className="w-3 h-3" /> {stats?.total_tokens ?? 0} tokens (${stats?.total_cost_usd ?? 0})
            </p>
          </div>
        </section>

        {/* Interactive Red-Team Simulator */}
        <Playground onRequestComplete={fetchStats} />

        {/* Privacy-Safe Audit Log Table */}
        <section className="bg-slate-900/90 border border-slate-800 rounded-2xl p-6 overflow-x-auto">
          <h2 className="text-lg font-bold text-white mb-1">Anonymized Audit Logs (MongoDB)</h2>
          <p className="text-xs text-slate-400 mb-4">
            Raw prompts are never stored—only one-way SHA-256 hashes and guardrail verdicts.
          </p>

          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase">
                <th className="py-2.5 pr-4">Prompt Hash</th>
                <th className="py-2.5 pr-4">Verdict</th>
                <th className="py-2.5 pr-4">PII Masked</th>
                <th className="py-2.5 pr-4">Faithfulness</th>
                <th className="py-2.5 pr-4">Guardrail Latency</th>
                <th className="py-2.5">Tokens</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {stats?.recent_logs?.length ? (
                stats.recent_logs.map((log, i) => (
                  <tr key={i} className="text-slate-300">
                    <td className="py-2.5 pr-4 text-cyan-400">{log.prompt_hash}</td>
                    <td className="py-2.5 pr-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] ${
                          log.injection_blocked
                            ? "bg-red-950 text-red-300 border border-red-800"
                            : "bg-emerald-950 text-emerald-300 border border-emerald-800"
                        }`}
                      >
                        {log.status}
                      </span>
                    </td>
                    <td className="py-2.5 pr-4">{log.pii_redacted_count}</td>
                    <td className="py-2.5 pr-4">{(log.faithfulness_score * 100).toFixed(0)}%</td>
                    <td className="py-2.5 pr-4">{log.guardrail_latency_ms} ms</td>
                    <td className="py-2.5">{log.total_tokens}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                    No logs yet. Click one of the Attack Presets above to test your firewall!
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </section>
      </div>
    </main>
  );
}
