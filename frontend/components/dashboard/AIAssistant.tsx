'use client';

import { useState, useRef, useEffect } from 'react';

// ─── Types ────────────────────────────────────────────────────────────────────

interface Message {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: Date;
}

// ─── Mock AI responses (replace with /api/assistant/chat stream) ──────────────

const SUGGESTION_PROMPTS = [
  'What is the blast radius of this incident?',
  'Suggest containment steps for the DDoS attack',
  'Map detected events to MITRE ATT&CK',
  'Which OT assets are at highest risk?',
];

async function fetchAIResponse(userMessage: string): Promise<string> {
  try {
    const res = await fetch('/api/assistant/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: userMessage }),
    });
    if (!res.ok) throw new Error("API call failed");
    const data = await res.json();
    return data.response;
  } catch (err) {
    console.warn("AI Assistant API failed. Falling back to local offline mock.");
    await new Promise(r => setTimeout(r, 800));

    const lower = userMessage.toLowerCase();

    if (lower.includes('blast radius') || lower.includes('impact') || lower.includes('lateral'))
      return `*(Offline Mode)*\n\n**Blast Radius Analysis (Fallback):**\n\nBased on current network topology, compromised host has **3 lateral paths** to the OT segment:\n\n• \`10.100.2.1\` → SCADA-CTRL-01 (CRITICAL)\n• \`10.100.3.4\` → RTU-GW-04 (HIGH)\n• \`172.16.1.2\` → Sensor-Hub-B (MEDIUM)\n\n**Recommended action:** Trigger playbook \`PB-ISOLATE-ENDPOINT\` immediately.`;

    if (lower.includes('ddos') || lower.includes('contain'))
      return `*(Offline Mode)*\n\n**Containment Steps — DDoS (T1498 Fallback):**\n\n1. 🚫 **Block source IPs** at perimeter firewalls\n2. 📡 **Rate-limit** port 80/443 traffic to 50 Mbps at edge router\n3. 🔄 **Activate scrubbing** — route DNS/web traffic through upstream proxy\n\nPlaybook **PB-DDOS-RESPONSE** automates these steps in <30 seconds.`;

    if (lower.includes('mitre') || lower.includes('att&ck') || lower.includes('attack'))
      return `*(Offline Mode)*\n\n**MITRE ATT&CK Mapping (Fallback):**\n\n| Technique ID | Name | Tactic | Count |\n|---|---|---|---|\n| T1498 | Network DoS | Impact | 47 |\n| T1110 | Brute Force | Cred Access | 23 |\n| T1486 | Data Encrypted | Impact | 2 |\n| T1021 | Remote Services | Lateral Movement | 8 |\n\n**Priority:** Investigate T1486 (Ransomware staging) immediately on OT segment.`;

    if (lower.includes('ot') || lower.includes('risk') || lower.includes('asset'))
      return `*(Offline Mode)*\n\n**Highest-Risk OT Assets (Fallback):**\n\n1. 🔴 **SCADA-CTRL-01** (\`10.100.2.1\`) — Exposed, no MFA, unpatched\n2. 🟠 **RTU-GW-04** (\`10.100.3.4\`) — EOL firmware (DNP3 exposed)\n3. 🟠 **HMI-STATION-2** (\`10.100.1.8\`) — Flat access path from IT zone\n\n**Recommended:** segment IT (\`192.168.x.x\`) from OT (\`10.100.x.x\`) networks.`;

    return `*(Offline Mode)*\n\nI've analyzed the threat landscape. Based on cached local context:\n\n• **Threat status:** Elevated\n• **OT zone security:** 54% health score\n• **Active indicators:** DDoS flooding (T1498), Credential access (T1110)\n\nWhat other security details or CVE metrics would you like to investigate?`;
  }
}

// ─── Typing Indicator ─────────────────────────────────────────────────────────

function TypingIndicator() {
  return (
    <div className="flex items-center gap-1 px-3 py-2">
      {[0, 0.15, 0.3].map((delay, i) => (
        <div
          key={i}
          className="w-1.5 h-1.5 rounded-full bg-blue-400/60 animate-bounce"
          style={{ animationDelay: `${delay}s`, animationDuration: '0.8s' }}
        />
      ))}
    </div>
  );
}

// ─── Message Bubble ───────────────────────────────────────────────────────────

function MessageBubble({ msg }: { msg: Message }) {
  const isUser = msg.role === 'user';

  // Render markdown-lite: bold, tables, bullets
  const renderContent = (content: string) => {
    const lines = content.split('\n');
    return lines.map((line, i) => {
      if (line.startsWith('| ')) {
        // Table row
        const cells = line.split('|').filter(Boolean).map(c => c.trim());
        return (
          <div key={i} className="flex text-[10px] font-mono border-b border-white/5">
            {cells.map((cell, j) => (
              <span key={j} className="flex-1 px-1 py-0.5 text-white/70">{cell}</span>
            ))}
          </div>
        );
      }
      if (line.startsWith('|---')) return null;
      const formatted = line
        .replace(/\*\*(.+?)\*\*/g, '<strong class="text-white font-semibold">$1</strong>')
        .replace(/`(.+?)`/g, '<code class="bg-white/10 px-1 rounded text-blue-300 text-[10px] font-mono">$1</code>');
      return (
        <p
          key={i}
          className="leading-relaxed"
          dangerouslySetInnerHTML={{ __html: formatted }}
        />
      );
    }).filter(Boolean);
  };

  return (
    <div className={`flex ${isUser ? 'justify-end' : 'justify-start'} gap-2`}>
      {!isUser && (
        <div className="w-6 h-6 rounded-full bg-gradient-to-br from-blue-500 to-violet-600 flex items-center justify-center shrink-0 text-[10px] font-bold mt-0.5">
          AI
        </div>
      )}
      <div
        className={`max-w-[85%] rounded-xl px-3 py-2.5 text-xs space-y-1 ${
          isUser
            ? 'bg-blue-600/30 border border-blue-500/30 text-blue-100'
            : 'bg-white/5 border border-white/10 text-white/80'
        }`}
      >
        {renderContent(msg.content)}
        <div className="text-[9px] text-white/25 mt-1" suppressHydrationWarning>
          {msg.timestamp.toLocaleTimeString('en-US', { hour12: false })}
        </div>
      </div>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export default function AIAssistant() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput]     = useState('');
  const [loading, setLoading] = useState(false);
  const bottomRef             = useRef<HTMLDivElement>(null);

  // Seed the intro message on client mount only — avoids SSR hydration mismatch
  // from `new Date()` producing different values on server vs client.
  useEffect(() => {
    setMessages([
      {
        id: 'intro',
        role: 'assistant',
        content: "Hello, I'm your **Cyber Resilience AI Assistant**. I have full context of the current threat landscape, active incidents, and your OT/IT topology.\n\nHow can I help you investigate?",
        timestamp: new Date(),
      }
    ]);
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, loading]);

  const sendMessage = async (text: string) => {
    if (!text.trim() || loading) return;

    const userMsg: Message = {
      id:        Date.now().toString(),
      role:      'user',
      content:   text.trim(),
      timestamp: new Date(),
    };

    setMessages(prev => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const response = await fetchAIResponse(text);
      setMessages(prev => [...prev, {
        id:        Date.now().toString() + '_ai',
        role:      'assistant',
        content:   response,
        timestamp: new Date(),
      }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-col h-full gap-2">
      {/* Messages */}
      <div className="flex-1 overflow-y-auto space-y-3 pr-1 scrollbar-thin scrollbar-track-transparent scrollbar-thumb-white/10">
        {messages.map(msg => (
          <MessageBubble key={msg.id} msg={msg} />
        ))}
        {loading && (
          <div className="flex justify-start">
            <div className="bg-white/5 border border-white/10 rounded-xl">
              <TypingIndicator />
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Quick Suggestions */}
      <div className="flex flex-wrap gap-1">
        {SUGGESTION_PROMPTS.map(p => (
          <button
            key={p}
            onClick={() => sendMessage(p)}
            disabled={loading}
            className="text-[10px] px-2 py-1 rounded-md bg-white/5 hover:bg-blue-500/20 border border-white/10 hover:border-blue-500/30 text-white/50 hover:text-blue-300 transition-all duration-200 disabled:opacity-40"
          >
            {p}
          </button>
        ))}
      </div>

      {/* Input */}
      <div className="flex gap-2">
        <input
          type="text"
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && sendMessage(input)}
          placeholder="Ask about threats, incidents, or assets…"
          disabled={loading}
          className="flex-1 bg-white/5 border border-white/10 focus:border-blue-500/50 rounded-lg px-3 py-2 text-xs text-white placeholder-white/25 outline-none transition-colors duration-200 disabled:opacity-50"
        />
        <button
          onClick={() => sendMessage(input)}
          disabled={loading || !input.trim()}
          className="px-3 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed text-white text-xs font-medium transition-colors duration-200 shrink-0"
        >
          {loading ? '…' : '→'}
        </button>
      </div>
    </div>
  );
}
