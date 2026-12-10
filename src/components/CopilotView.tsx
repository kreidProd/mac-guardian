import React, { useEffect, useState } from 'react';
import { Bot, Clock, Eraser, Send, ShieldCheck, Sparkles, Terminal } from 'lucide-react';
import type { ChatMessage, InstalledModel, ModelRoles } from '@/lib/types';

interface CopilotViewProps {
  activeModel: string;
  modelRoles: ModelRoles;
  installedModels: InstalledModel[];
  ollamaOnline: boolean;
  latestScanDate: string | null;
  pendingPrompt: string | null;
  onConsumePrompt: () => void;
  onSendChat: (
    messages: ChatMessage[],
    attachLatestScan: boolean,
    model?: string
  ) => Promise<{ model: string; reply: string; durationMs: number }>;
}

const STARTER_PROMPTS = [
  'Summarize any security risks or unapproved changes in my latest scan.',
  'Which TCP listening ports in my scan are exposed to LAN vs localhost?',
  'Give me a hardened macOS developer checklist for LaunchAgents and Firewall.',
  'Compare my security, code, and fast Ollama model slots for offline triage.',
];

function uniqueModelChoices(
  activeModel: string,
  roles: ModelRoles,
  installed: InstalledModel[]
): string[] {
  const seen = new Set<string>();
  const ordered = [activeModel, roles.security, roles.code, roles.fast, ...installed.map((m) => m.name)];
  return ordered.filter((item) => {
    const trimmed = (item || '').trim();
    if (!trimmed || seen.has(trimmed)) return false;
    seen.add(trimmed);
    return true;
  });
}

export function CopilotView({
  activeModel,
  modelRoles,
  installedModels,
  ollamaOnline,
  latestScanDate,
  pendingPrompt,
  onConsumePrompt,
  onSendChat,
}: CopilotViewProps) {
  const [selectedModel, setSelectedModel] = useState<string>(activeModel);
  const [attachScan, setAttachScan] = useState<boolean>(true);
  const [input, setInput] = useState<string>('');
  const [sending, setSending] = useState<boolean>(false);
  const [lastLatencyMs, setLastLatencyMs] = useState<number | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content:
        'Mac Guardian Offline SOC Console ready ($0 local inference via Ollama). Ask about any binary, LaunchAgent, listening port, or paste a suspicious command to audit before running.',
    },
  ]);

  useEffect(() => {
    setSelectedModel(activeModel);
  }, [activeModel]);

  useEffect(() => {
    if (!pendingPrompt) return;
    setInput(pendingPrompt);
    onConsumePrompt();
  }, [pendingPrompt, onConsumePrompt]);

  const choices = uniqueModelChoices(activeModel, modelRoles, installedModels);

  async function submitPrompt(rawText?: string) {
    const promptText = (rawText ?? input).trim();
    if (!promptText || sending) return;
    const nextHistory: ChatMessage[] = [...messages, { role: 'user', content: promptText }];
    setMessages(nextHistory);
    setInput('');
    setSending(true);
    try {
      const res = await onSendChat(nextHistory, attachScan, selectedModel);
      setLastLatencyMs(res.durationMs);
      setMessages([...nextHistory, { role: 'assistant', content: res.reply }]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setMessages([
        ...nextHistory,
        {
          role: 'assistant',
          content: `Local Ollama request could not complete: ${msg}. Make sure Ollama is running locally on port 11434 and model '${selectedModel}' is pulled.`,
        },
      ]);
    } finally {
      setSending(false);
    }
  }

  return (
    <div data-testid="copilot-view" className="grid grid-cols-1 lg:grid-cols-12 gap-5">
      <div className="lg:col-span-8 mg-card flex flex-col h-[680px] overflow-hidden">
        <div
          className="h-12 px-4 border-b flex flex-wrap items-center justify-between gap-2"
          style={{ borderColor: 'var(--mg-border)' }}
        >
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Bot className="w-4 h-4" />
            <span>Offline SOC AI Chat</span>
            <span
              className={`px-2 py-0.5 rounded text-[10px] font-mono-tab font-bold ${
                ollamaOnline ? 'mg-pill-emerald' : 'mg-pill-amber'
              }`}
            >
              {ollamaOnline ? 'OLLAMA LIVE · $0' : 'OFFLINE DISK MODE'}
            </span>
          </div>

          <div className="flex items-center gap-2">
            {lastLatencyMs !== null && (
              <span className="text-xs font-mono-tab flex items-center gap-1" style={{ color: 'var(--mg-muted)' }}>
                <Clock className="w-3.5 h-3.5" />
                {(lastLatencyMs / 1000).toFixed(2)}s
              </span>
            )}
            <select
              aria-label="Active chat model"
              value={selectedModel}
              onChange={(e) => setSelectedModel(e.target.value)}
              className="h-8 px-2.5 rounded-lg border text-xs font-mono-tab"
              style={{
                backgroundColor: 'var(--mg-subtle)',
                borderColor: 'var(--mg-border)',
                color: 'var(--mg-text)',
              }}
            >
              {choices.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => setMessages(messages.slice(0, 1))}
              className="mg-btn-secondary !h-8 !px-2.5 !text-xs"
            >
              <Eraser className="w-3.5 h-3.5" />
              Clear
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {messages.map((m, idx) => {
            const isUser = m.role === 'user';
            return (
              <div key={idx} className={`flex ${isUser ? 'justify-end' : 'justify-start'}`}>
                <div
                  className="max-w-[85%] rounded-xl px-3.5 py-2.5 border text-xs whitespace-pre-wrap leading-relaxed"
                  style={{
                    backgroundColor: isUser ? 'var(--mg-subtle)' : 'var(--mg-surface)',
                    borderColor: isUser ? 'var(--mg-border-strong)' : 'var(--mg-border)',
                    color: 'var(--mg-text)',
                  }}
                >
                  <div className="text-[10px] font-mono-tab font-semibold mb-1" style={{ color: 'var(--mg-muted)' }}>
                    {isUser ? 'YOU' : `GUARDIAN · ${selectedModel}`}
                  </div>
                  <div>{m.content}</div>
                </div>
              </div>
            );
          })}
          {sending && (
            <div className="text-xs font-mono-tab px-2" style={{ color: 'var(--mg-muted)' }}>
              Running local inference on {selectedModel}…
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submitPrompt();
          }}
          className="p-3.5 border-t space-y-2.5"
          style={{ borderColor: 'var(--mg-border)' }}
        >
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <label className="flex items-center gap-2 text-xs cursor-pointer select-none">
              <input
                type="checkbox"
                checked={attachScan}
                onChange={(e) => setAttachScan(e.target.checked)}
                className="rounded"
              />
              <span>
                Attach latest host telemetry ({latestScanDate || 'current snapshot'}) to prompt
              </span>
            </label>
            <span className="text-[11px] font-mono-tab" style={{ color: 'var(--mg-muted)' }}>
              100% local · Zero cloud egress
            </span>
          </div>

          <div className="flex items-center gap-2">
            <input
              data-testid="copilot-input"
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about a LaunchAgent, SHA-256 hash, open TCP port, or shell script…"
              className="flex-1 h-9 px-3 rounded-lg border text-xs"
              style={{
                backgroundColor: 'var(--mg-subtle)',
                borderColor: 'var(--mg-border)',
                color: 'var(--mg-text)',
              }}
            />
            <button
              data-testid="copilot-send"
              type="submit"
              disabled={sending || !input.trim()}
              className="mg-btn-primary"
            >
              <Send className="w-3.5 h-3.5" />
              Send
            </button>
          </div>
        </form>
      </div>

      <div className="lg:col-span-4 space-y-4">
        <div className="mg-card p-4 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Sparkles className="w-4 h-4" />
            <span>One-Click Security Prompts</span>
          </div>
          <div className="space-y-2">
            {STARTER_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => void submitPrompt(q)}
                className="w-full p-2.5 rounded-lg border text-left text-xs transition cursor-pointer hover:opacity-90"
                style={{
                  backgroundColor: 'var(--mg-subtle)',
                  borderColor: 'var(--mg-border)',
                  color: 'var(--mg-text)',
                }}
              >
                {q}
              </button>
            ))}
          </div>
        </div>

        <div className="mg-card p-4 space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-sm">
            <Terminal className="w-4 h-4" />
            <span>Role Slot Routing</span>
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Security Analyst</span>
              <button
                type="button"
                onClick={() => setSelectedModel(modelRoles.security)}
                className="font-mono-tab font-semibold underline cursor-pointer"
              >
                {modelRoles.security}
              </button>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Code & Script Auditor</span>
              <button
                type="button"
                onClick={() => setSelectedModel(modelRoles.code)}
                className="font-mono-tab font-semibold underline cursor-pointer"
              >
                {modelRoles.code}
              </button>
            </div>
            <div className="flex items-center justify-between">
              <span style={{ color: 'var(--mg-muted)' }}>Fast Triage</span>
              <button
                type="button"
                onClick={() => setSelectedModel(modelRoles.fast)}
                className="font-mono-tab font-semibold underline cursor-pointer"
              >
                {modelRoles.fast}
              </button>
            </div>
          </div>
        </div>

        <div className="mg-card p-4 space-y-1.5">
          <div className="flex items-center gap-2 font-semibold text-xs">
            <ShieldCheck className="w-4 h-4" />
            <span>Offline Privacy Guarantee</span>
          </div>
          <p className="text-xs leading-relaxed" style={{ color: 'var(--mg-secondary)' }}>
            Prompts, file hashes, and scan diffs never leave your Mac. Inference speaks directly from the native Rust core to your local Ollama daemon.
          </p>
        </div>
      </div>
    </div>
  );
}
