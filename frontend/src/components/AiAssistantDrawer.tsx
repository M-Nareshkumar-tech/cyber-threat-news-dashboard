import { useEffect, useRef, useState } from "react";
import {
  Bot,
  Check,
  Copy,
  ExternalLink,
  ImagePlus,
  Layers,
  Mic,
  MicOff,
  Send,
  Sparkles,
  Trash2,
  User,
  Volume2,
  VolumeX,
  X,
  ZoomIn,
} from "lucide-react";
import { api, ApiError } from "../services/api";
import type {
  AssistantChatMessage,
  AssistantReferencedAlert,
  ThreatAlert,
} from "../types/threat";
import { SeverityBadge } from "./Badges";

type ResponseMode = "concise" | "detailed" | "executive";
type VoiceLang = "en-IN" | "ta-IN" | "hi-IN";

interface AiAssistantDrawerProps {
  open: boolean;
  onClose: () => void;
  focusedAlert: ThreatAlert | null;
  allAlerts: ThreatAlert[];
  stackItems?: string[];
  onSelectAlert: (alert: ThreatAlert) => void;
  onClearFocus: () => void;
  onToast: (msg: string, type?: "info" | "success" | "warn") => void;
}

interface PendingImage {
  dataUrl: string;
  mimeType: string;
  name: string;
  sizeKb: number;
}

const CHAT_STORAGE_KEY = "threatwatch_ai_history";
const MAX_IMAGES = 3;
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);

const IMAGE_PRESETS: Array<{ label: string; prompt: string }> = [
  { label: "Scan Phishing", prompt: "Inspect these screenshots for phishing red flags, spoofed domains, urgency tactics, and verdict." },
  { label: "Extract IOCs", prompt: "Extract all visible IOCs (CVEs, IP addresses, URLs, domains, hashes, emails) from these screenshots." },
  { label: "Explain Log", prompt: "Break down the error/log shown here, identify root cause, and suggest exact defensive remediation steps." },
  { label: "Check Risk", prompt: "Assess the cybersecurity severity of what is shown in these images and provide top 3 action items." },
];

const INITIAL_MESSAGE: AssistantChatMessage = {
  role: "assistant",
  content:
    "I'm **ThreatWatch AI Copilot**. Type or **speak in English / Tamil / Hindi**, or attach up to **3 screenshots** (drag, upload, or `Ctrl+V`) for instant Gemini Vision breakdown.",
};

const STARTER_PROMPTS = [
  "Give me an overview of the current threat posture",
  "Show the top high-risk threats right now",
  "Most referenced CVEs across live alerts",
  "Latest ransomware campaigns and triage steps",
];

function loadSavedHistory(): AssistantChatMessage[] {
  try {
    const raw = localStorage.getItem(CHAT_STORAGE_KEY);
    if (!raw) return [INITIAL_MESSAGE];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) return parsed.slice(-20);
  } catch {
    // Ignore storage errors
  }
  return [INITIAL_MESSAGE];
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function formatInlineMarkdown(raw: string): string {
  return escapeHtml(raw)
    .replace(/\*\*(.+?)\*\*/g, '<strong class="font-semibold text-slate-900 dark:text-white">$1</strong>')
    .replace(/\*(.+?)\*/g, '<em class="italic opacity-90">$1</em>')
    .replace(/_(.+?)_/g, '<em class="italic opacity-80">$1</em>')
    .replace(
      /`(.+?)`/g,
      '<code class="rounded bg-slate-200/80 dark:bg-white/10 px-1 py-0.5 font-mono text-[11px] text-[#2563eb] dark:text-[#60a5fa]">$1</code>'
    );
}

function stripForSpeech(text: string): string {
  return text
    .replace(/```[\s\S]*?```/g, " code snippet omitted. ")
    .replace(/[*_`#>-]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function MessageContent({
  text,
  onCopyCode,
}: {
  text: string;
  onCopyCode: (code: string) => void;
}) {
  const segments = text.split(/(```[\s\S]*?```)/g);

  return (
    <div className="space-y-2">
      {segments.map((seg, sIdx) => {
        if (seg.startsWith("```") && seg.endsWith("```")) {
          const inner = seg.slice(3, -3);
          const newlineIdx = inner.indexOf("\n");
          const lang = newlineIdx !== -1 ? inner.slice(0, newlineIdx).trim() : "code";
          const codeBody = newlineIdx !== -1 ? inner.slice(newlineIdx + 1).trim() : inner.trim();

          return (
            <div
              key={sIdx}
              className="rounded-lg border border-[#d8e0ea] dark:border-white/10 bg-white dark:bg-[#0b0d12] overflow-hidden"
            >
              <div className="px-3 py-1.5 border-b border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#141822] flex items-center justify-between text-[10px] font-mono text-slate-500 dark:text-slate-400">
                <span className="uppercase">{lang || "code"}</span>
                <button
                  type="button"
                  onClick={() => onCopyCode(codeBody)}
                  className="inline-flex items-center gap-1 text-[#2563eb] dark:text-[#60a5fa] hover:underline"
                >
                  <Copy className="h-2.5 w-2.5" />
                  Copy
                </button>
              </div>
              <pre className="overflow-x-auto p-3 text-[11px] font-mono leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre">
                {codeBody}
              </pre>
            </div>
          );
        }

        const lines = seg.split("\n");
        return (
          <div key={sIdx} className="space-y-1">
            {lines.map((line, lIdx) => {
              const trimmed = line.trim();
              if (!trimmed) return <div key={lIdx} className="h-1" />;
              if (trimmed.startsWith("### ") || trimmed.startsWith("## ")) {
                const heading = trimmed.replace(/^#{2,3}\s+/, "");
                return (
                  <p
                    key={lIdx}
                    className="font-semibold text-slate-900 dark:text-white pt-1"
                    dangerouslySetInnerHTML={{ __html: formatInlineMarkdown(heading) }}
                  />
                );
              }
              if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
                return (
                  <div key={lIdx} className="flex items-start gap-2 pl-1">
                    <span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-slate-400 shrink-0" />
                    <span
                      className="flex-1"
                      dangerouslySetInnerHTML={{ __html: formatInlineMarkdown(trimmed.slice(2)) }}
                    />
                  </div>
                );
              }
              return (
                <p
                  key={lIdx}
                  dangerouslySetInnerHTML={{ __html: formatInlineMarkdown(line) }}
                />
              );
            })}
          </div>
        );
      })}
    </div>
  );
}

interface SpeechResultEventLike {
  resultIndex: number;
  results: ArrayLike<{
    isFinal: boolean;
    0: { transcript: string };
  }>;
}

interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  continuous: boolean;
  onresult: ((ev: SpeechResultEventLike) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

export function AiAssistantDrawer({
  open,
  onClose,
  focusedAlert,
  allAlerts,
  stackItems = [],
  onSelectAlert,
  onClearFocus,
  onToast,
}: AiAssistantDrawerProps) {
  const [messages, setMessages] = useState<AssistantChatMessage[]>(loadSavedHistory);
  const [mode, setMode] = useState<ResponseMode>("concise");
  const [voiceLang, setVoiceLang] = useState<VoiceLang>("en-IN");
  const [autoSendVoice, setAutoSendVoice] = useState(true);
  const [input, setInput] = useState("");
  const [interimTranscript, setInterimTranscript] = useState("");
  const [pendingImages, setPendingImages] = useState<PendingImage[]>([]);
  const [lightboxUrl, setLightboxUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isListening, setIsListening] = useState(false);
  const [speakingIdx, setSpeakingIdx] = useState<number | null>(null);
  const [sending, setSending] = useState(false);
  const [geminiEnabled, setGeminiEnabled] = useState<boolean | null>(null);
  const [modelName, setModelName] = useState("local-sqlite-rag");
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);

  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const latestFinalVoiceRef = useRef("");

  // Persist text chat history without large base64 images
  useEffect(() => {
    try {
      const stripped = messages
        .slice(-20)
        .map(({ image_preview: _a, image_previews: _b, ...rest }) => rest);
      localStorage.setItem(CHAT_STORAGE_KEY, JSON.stringify(stripped));
    } catch {
      // Ignore storage quota errors
    }
  }, [messages]);

  useEffect(() => {
    if (!open) {
      recognitionRef.current?.stop();
      setIsListening(false);
      setInterimTranscript("");
      setLightboxUrl(null);
      if (typeof window !== "undefined" && "speechSynthesis" in window) {
        window.speechSynthesis.cancel();
        setSpeakingIdx(null);
      }
      return;
    }
    api
      .fetchAssistantStatus()
      .then((st) => {
        setGeminiEnabled(st.gemini_enabled);
        setModelName(st.model);
      })
      .catch(() => setGeminiEnabled(false));
    setTimeout(() => inputRef.current?.focus(), 120);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        if (lightboxUrl) setLightboxUrl(null);
        else onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, lightboxUrl, onClose]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, sending, interimTranscript]);

  if (!open) return null;

  const processImageFiles = (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (!files.length) return;

    const remainingSlots = MAX_IMAGES - pendingImages.length;
    if (remainingSlots <= 0) {
      onToast(`Maximum ${MAX_IMAGES} screenshots allowed per message.`, "warn");
      return;
    }

    const toProcess = files.slice(0, remainingSlots);
    if (files.length > remainingSlots) {
      onToast(`Only ${remainingSlots} more image(s) added (max ${MAX_IMAGES}).`, "info");
    }

    toProcess.forEach((file) => {
      if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
        onToast(`Skipped "${file.name}" — only PNG, JPEG, WebP, or GIF supported.`, "warn");
        return;
      }
      if (file.size > MAX_IMAGE_BYTES) {
        onToast(`Skipped "${file.name}" — exceeds 4 MB limit.`, "warn");
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const dataUrl = typeof reader.result === "string" ? reader.result : "";
        if (dataUrl) {
          setPendingImages((prev) =>
            prev.length >= MAX_IMAGES
              ? prev
              : [
                  ...prev,
                  {
                    dataUrl,
                    mimeType: file.type,
                    name: file.name || "screenshot.png",
                    sizeKb: Math.max(1, Math.round(file.size / 1024)),
                  },
                ]
          );
        }
      };
      reader.readAsDataURL(file);
    });
  };

  const handlePaste = (e: React.ClipboardEvent) => {
    const items = e.clipboardData?.items;
    if (!items) return;
    const imgFiles: File[] = [];
    for (let i = 0; i < items.length; i++) {
      if (items[i].type.startsWith("image/")) {
        const file = items[i].getAsFile();
        if (file) imgFiles.push(file);
      }
    }
    if (imgFiles.length > 0) {
      e.preventDefault();
      processImageFiles(imgFiles);
      onToast("Screenshot attached — choose a preset or ask a question.", "info");
    }
  };

  const sendMessage = async (textOverride?: string) => {
    const rawPrompt = (textOverride ?? input).trim();
    const prompt =
      rawPrompt ||
      (pendingImages.length > 0
        ? "Analyze these screenshots for security threats, IOCs, and recommended actions."
        : "");
    if (!prompt || sending) return;

    const imagesToSend = [...pendingImages];
    const userMsg: AssistantChatMessage = {
      role: "user",
      content: prompt,
      image_previews: imagesToSend.map((i) => i.dataUrl),
    };
    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput("");
    setInterimTranscript("");
    setPendingImages([]);
    setSending(true);

    try {
      const apiHistory = nextHistory.slice(-8).map((m) => ({
        role: m.role,
        content: m.content,
      }));
      const res = await api.chatAssistant(
        prompt,
        focusedAlert?.id,
        apiHistory,
        mode,
        stackItems,
        undefined,
        undefined,
        imagesToSend.map((img) => ({ base64: img.dataUrl, mime_type: img.mimeType }))
      );
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          content: res.reply,
          engine: res.engine,
          referenced_alerts: res.referenced_alerts,
        },
      ]);
      setGeminiEnabled(res.engine === "gemini");
      setModelName(res.model);
    } catch (err) {
      const detail =
        err instanceof ApiError
          ? err.message
          : "Unable to reach AI Copilot backend. Ensure FastAPI is running.";
      onToast(detail, "warn");
      setMessages((prev) => [...prev, { role: "assistant", content: `Error: ${detail}` }]);
    } finally {
      setSending(false);
    }
  };

  const toggleVoiceInput = () => {
    if (isListening) {
      recognitionRef.current?.stop();
      setIsListening(false);
      setInterimTranscript("");
      return;
    }

    const win = window as unknown as {
      SpeechRecognition?: new () => SpeechRecognitionLike;
      webkitSpeechRecognition?: new () => SpeechRecognitionLike;
    };
    const SpeechRec = win.SpeechRecognition || win.webkitSpeechRecognition;
    if (!SpeechRec) {
      onToast("Voice input isn't supported in this browser. Try Chrome or Edge.", "warn");
      return;
    }

    latestFinalVoiceRef.current = "";
    setInterimTranscript("");
    const recognition = new SpeechRec();
    recognition.lang = voiceLang;
    recognition.interimResults = true;
    recognition.continuous = false;

    recognition.onresult = (event) => {
      let interim = "";
      let finalText = "";
      for (let i = event.resultIndex; i < event.results.length; i++) {
        const chunk = event.results[i][0].transcript;
        if (event.results[i].isFinal) {
          finalText += chunk;
        } else {
          interim += chunk;
        }
      }
      setInterimTranscript(interim.trim());
      if (finalText.trim()) {
        latestFinalVoiceRef.current = (latestFinalVoiceRef.current + " " + finalText.trim()).trim();
        setInput((prev) => (prev ? `${prev} ${finalText.trim()}` : finalText.trim()));
      }
    };

    recognition.onerror = () => {
      setIsListening(false);
      setInterimTranscript("");
      onToast("Voice capture stopped or mic permission denied.", "warn");
    };

    recognition.onend = () => {
      setIsListening(false);
      setInterimTranscript("");
      const spoken = latestFinalVoiceRef.current.trim();
      latestFinalVoiceRef.current = "";
      if (autoSendVoice && spoken) {
        sendMessage(spoken);
      }
    };

    recognitionRef.current = recognition;
    setIsListening(true);
    recognition.start();
  };

  const toggleSpeak = (text: string, idx: number) => {
    if (!("speechSynthesis" in window)) {
      onToast("Read aloud isn't supported in this browser.", "warn");
      return;
    }
    if (speakingIdx === idx) {
      window.speechSynthesis.cancel();
      setSpeakingIdx(null);
      return;
    }
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(stripForSpeech(text));
    utterance.lang = voiceLang;
    utterance.rate = 1.02;
    utterance.onend = () => setSpeakingIdx(null);
    utterance.onerror = () => setSpeakingIdx(null);
    setSpeakingIdx(idx);
    window.speechSynthesis.speak(utterance);
  };

  const handleOpenRef = (ref: AssistantReferencedAlert) => {
    const found = allAlerts.find((a) => a.id === ref.id);
    if (found) onSelectAlert(found);
    else onToast("Alert not loaded in current list — try refreshing.", "info");
  };

  const handleCopyText = async (text: string, idx?: number) => {
    try {
      await navigator.clipboard.writeText(text);
      if (typeof idx === "number") {
        setCopiedIdx(idx);
        setTimeout(() => setCopiedIdx(null), 1800);
      }
      onToast("Copied to clipboard.", "success");
    } catch {
      onToast("Clipboard permission denied.", "warn");
    }
  };

  const handleClear = () => {
    window.speechSynthesis?.cancel();
    setSpeakingIdx(null);
    setPendingImages([]);
    setInterimTranscript("");
    setMessages([INITIAL_MESSAGE]);
    try {
      localStorage.removeItem(CHAT_STORAGE_KEY);
    } catch {
      // Ignore
    }
  };

  const starterList = focusedAlert
    ? ["Explain this alert and recommend triage steps", "Write a KQL hunting query for this threat"]
    : stackItems.length > 0
      ? ["Which live alerts affect My Stack?", ...STARTER_PROMPTS.slice(0, 3)]
      : STARTER_PROMPTS;

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="absolute inset-0 bg-slate-950/60 backdrop-blur-sm animate-fade-in"
        onClick={onClose}
      />

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          if (e.dataTransfer.files?.length) processImageFiles(e.dataTransfer.files);
        }}
        className={`relative z-10 w-full max-w-lg h-[100dvh] bg-white dark:bg-[#12161f] border-l shadow-modal flex flex-col overflow-hidden animate-slide-in-right transition-colors ${
          isDragging
            ? "border-[#2563eb] ring-2 ring-inset ring-blue-500/40"
            : "border-[#d8e0ea] dark:border-white/[0.08]"
        }`}
      >
        {/* Standardized h-16 Header */}
        <div className="h-16 shrink-0 px-6 border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-8 w-8 shrink-0 rounded-lg bg-[#2563eb] dark:bg-[#3b82f6] flex items-center justify-center">
              <Sparkles className="h-4 w-4 text-white" />
            </div>
            <div className="min-w-0">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                ThreatWatch AI Copilot
              </h2>
              <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate">
                {geminiEnabled ? `Gemini Vision · ${modelName}` : "Local Intel Mode"}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={handleClear}
              title="Clear conversation"
              className="p-1.5 rounded-lg text-slate-400 hover:text-rose-500 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
            >
              <Trash2 className="h-4 w-4" />
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close AI Copilot"
              className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Toolbar: Response Mode + Voice Lang + Auto-Send + Stack */}
        <div className="px-5 py-2.5 border-b border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#0e1118] flex items-center justify-between gap-2 flex-wrap">
          <div className="inline-flex items-center rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#181d28] p-0.5">
            {(
              [
                { id: "concise", label: "Concise" },
                { id: "detailed", label: "Detailed" },
                { id: "executive", label: "Executive" },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setMode(opt.id)}
                className={`rounded-md px-2 py-1 text-[10px] font-medium transition-colors ${
                  mode === opt.id
                    ? "bg-[#2563eb] dark:bg-[#3b82f6] text-white"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1.5">
            {/* Voice Language Selector (EN / TA / HI) */}
            <select
              aria-label="Voice language"
              value={voiceLang}
              onChange={(e) => setVoiceLang(e.target.value as VoiceLang)}
              className="rounded-md border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#181d28] px-1.5 py-1 text-[10px] font-mono text-slate-700 dark:text-slate-300 focus:outline-none"
            >
              <option value="en-IN">EN</option>
              <option value="ta-IN">TA</option>
              <option value="hi-IN">HI</option>
            </select>

            <button
              type="button"
              onClick={() => setAutoSendVoice((v) => !v)}
              title="Automatically send message after you finish speaking"
              className={`rounded-md border px-2 py-1 text-[10px] font-mono transition-colors ${
                autoSendVoice
                  ? "border-blue-500/30 bg-blue-600/10 text-[#2563eb] dark:text-[#60a5fa]"
                  : "border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#181d28] text-slate-500 dark:text-slate-400"
              }`}
            >
              Auto-send {autoSendVoice ? "ON" : "OFF"}
            </button>

            {stackItems.length > 0 && (
              <span
                title={`Stack: ${stackItems.join(", ")}`}
                className="inline-flex items-center gap-1 rounded-full border border-blue-500/25 bg-blue-600/10 px-2 py-0.5 text-[10px] font-mono text-[#2563eb] dark:text-[#60a5fa]"
              >
                <Layers className="h-2.5 w-2.5" />
                {stackItems.length}
              </span>
            )}
          </div>
        </div>

        {/* Focused Alert Context Banner */}
        {focusedAlert && (
          <div className="px-5 py-2 bg-blue-600/[0.06] dark:bg-blue-500/[0.08] border-b border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-between gap-2 text-xs">
            <div className="min-w-0">
              <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-[#2563eb] dark:text-[#60a5fa] block">
                Focused Alert
              </span>
              <p className="text-[11px] font-medium text-slate-800 dark:text-slate-200 truncate">
                {focusedAlert.title}
              </p>
            </div>
            <button
              type="button"
              onClick={onClearFocus}
              className="p-1 rounded text-slate-500 hover:text-slate-900 dark:hover:text-white shrink-0"
              title="Remove alert focus"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* Messages */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {isDragging && (
            <div className="rounded-xl border-2 border-dashed border-[#3b82f6] bg-blue-600/10 p-6 text-center text-xs font-medium text-[#2563eb] dark:text-[#60a5fa]">
              Drop up to {MAX_IMAGES} screenshots here for Gemini Vision breakdown
            </div>
          )}

          {messages.map((msg, idx) => {
            const isUser = msg.role === "user";
            const previews = msg.image_previews ?? (msg.image_preview ? [msg.image_preview] : []);
            return (
              <div
                key={idx}
                className={`flex gap-2.5 ${isUser ? "justify-end" : "justify-start"}`}
              >
                {!isUser && (
                  <div className="h-7 w-7 shrink-0 rounded-lg bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-center mt-0.5">
                    <Bot className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                  </div>
                )}

                <div className="max-w-[86%] space-y-2">
                  <div
                    className={`rounded-xl px-3.5 py-2.5 text-xs leading-relaxed space-y-2 ${
                      isUser
                        ? "bg-[#2563eb] dark:bg-[#3b82f6] text-white"
                        : "bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] text-slate-700 dark:text-slate-200"
                    }`}
                  >
                    {previews.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {previews.map((url, pIdx) => (
                          <button
                            key={pIdx}
                            type="button"
                            onClick={() => setLightboxUrl(url)}
                            title="Click to zoom screenshot"
                            className="group relative rounded-lg overflow-hidden border border-white/20"
                          >
                            <img
                              src={url}
                              alt={`Attachment ${pIdx + 1}`}
                              className="h-24 w-auto max-w-[160px] object-cover"
                            />
                            <span className="absolute inset-0 bg-slate-950/0 group-hover:bg-slate-950/40 flex items-center justify-center transition-colors">
                              <ZoomIn className="h-4 w-4 text-white opacity-0 group-hover:opacity-100 transition-opacity" />
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                    {isUser ? (
                      <p>{msg.content}</p>
                    ) : (
                      <MessageContent
                        text={msg.content}
                        onCopyCode={(code) => handleCopyText(code)}
                      />
                    )}
                  </div>

                  {!isUser && msg.referenced_alerts && msg.referenced_alerts.length > 0 && (
                    <div className="space-y-1.5 pt-0.5">
                      <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400 px-1">
                        Referenced Alerts
                      </p>
                      {msg.referenced_alerts.map((ref) => (
                        <button
                          key={ref.id}
                          type="button"
                          onClick={() => handleOpenRef(ref)}
                          className="group w-full text-left rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-2.5 py-2 transition-colors"
                        >
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <SeverityBadge severity={ref.severity} />
                            <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 inline-flex items-center gap-1">
                              {ref.source}
                              <ExternalLink className="h-2.5 w-2.5" />
                            </span>
                          </div>
                          <p className="text-[11px] font-medium text-slate-800 dark:text-slate-200 line-clamp-1 group-hover:text-[#2563eb] dark:group-hover:text-[#60a5fa]">
                            {ref.title}
                          </p>
                        </button>
                      ))}
                    </div>
                  )}

                  {!isUser && idx > 0 && (
                    <div className="flex items-center gap-3 px-1">
                      <button
                        type="button"
                        onClick={() => handleCopyText(msg.content, idx)}
                        className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-500 dark:text-slate-400 hover:text-[#2563eb] dark:hover:text-[#60a5fa] transition-colors"
                      >
                        {copiedIdx === idx ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-500" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>

                      <button
                        type="button"
                        onClick={() => toggleSpeak(msg.content, idx)}
                        className={`inline-flex items-center gap-1 text-[10px] font-mono transition-colors ${
                          speakingIdx === idx
                            ? "text-[#2563eb] dark:text-[#60a5fa] font-semibold"
                            : "text-slate-500 dark:text-slate-400 hover:text-[#2563eb] dark:hover:text-[#60a5fa]"
                        }`}
                      >
                        {speakingIdx === idx ? (
                          <>
                            <VolumeX className="h-3 w-3" /> Stop
                          </>
                        ) : (
                          <>
                            <Volume2 className="h-3 w-3" /> Listen
                          </>
                        )}
                      </button>
                    </div>
                  )}
                </div>

                {isUser && (
                  <div className="h-7 w-7 shrink-0 rounded-lg bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-center mt-0.5">
                    <User className="h-3.5 w-3.5 text-slate-500 dark:text-slate-400" />
                  </div>
                )}
              </div>
            );
          })}

          {sending && (
            <div className="flex items-center gap-2.5">
              <div className="h-7 w-7 shrink-0 rounded-lg bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] flex items-center justify-center">
                <Bot className="h-3.5 w-3.5 text-slate-500" />
              </div>
              <div className="rounded-xl bg-[#f5f7fa] dark:bg-[#181d28] border border-[#d8e0ea] dark:border-white/[0.08] px-4 py-3 flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-slate-400 animate-bounce" />
                <span className="h-1.5 w-1.5 rounded-full bg-slate-400 animate-bounce [animation-delay:120ms]" />
                <span className="h-1.5 w-1.5 rounded-full bg-slate-400 animate-bounce [animation-delay:240ms]" />
              </div>
            </div>
          )}

          {messages.length <= 1 && !sending && (
            <div className="pt-2 space-y-2">
              <p className="text-[10px] font-mono uppercase tracking-[0.12em] text-slate-500 dark:text-slate-400">
                Suggested Prompts
              </p>
              <div className="flex flex-col gap-1.5">
                {starterList.map((prompt) => (
                  <button
                    key={prompt}
                    type="button"
                    onClick={() => sendMessage(prompt)}
                    className="text-left rounded-lg border border-[#d8e0ea] dark:border-white/[0.08] bg-white dark:bg-[#151a24] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 px-3 py-2 text-xs text-slate-700 dark:text-slate-300 transition-colors"
                  >
                    {prompt}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div ref={bottomRef} />
        </div>

        {/* Footer: Live Voice Bar + Multi-Image Presets/Thumbnails + Input */}
        <div className="border-t border-[#d8e0ea] dark:border-white/[0.08] bg-[#f5f7fa] dark:bg-[#0e1118]">
          {/* Animated Voice Waveform + Live Interim Transcript */}
          {isListening && (
            <div className="px-5 pt-3 flex items-center gap-2.5 text-xs">
              <div className="inline-flex items-end gap-0.5 h-4 shrink-0" aria-hidden="true">
                <span className="w-1 h-2 rounded-full bg-rose-500 animate-pulse" />
                <span className="w-1 h-4 rounded-full bg-rose-500 animate-bounce" />
                <span className="w-1 h-3 rounded-full bg-rose-500 animate-pulse [animation-delay:150ms]" />
                <span className="w-1 h-2.5 rounded-full bg-rose-500 animate-bounce [animation-delay:220ms]" />
              </div>
              <span className="font-mono text-[11px] text-rose-600 dark:text-rose-400 truncate">
                {interimTranscript || `Listening (${voiceLang})...`}
              </span>
            </div>
          )}

          {/* Multi-Image Preview + One-Click Analysis Presets */}
          {pendingImages.length > 0 && (
            <div className="px-5 pt-3 space-y-2">
              <div className="flex flex-wrap gap-1.5">
                {IMAGE_PRESETS.map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => sendMessage(preset.prompt)}
                    className="rounded-full border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 hover:text-[#2563eb] dark:hover:text-[#60a5fa] px-2.5 py-0.5 text-[10px] font-medium text-slate-700 dark:text-slate-300 transition-colors"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {pendingImages.map((img, i) => (
                  <div key={`${img.name}-${i}`} className="relative">
                    <img
                      src={img.dataUrl}
                      alt={img.name}
                      onClick={() => setLightboxUrl(img.dataUrl)}
                      title={`${img.name} (${img.sizeKb} KB) — click to preview`}
                      className="h-14 w-14 rounded-lg object-cover border border-[#d8e0ea] dark:border-white/15 cursor-pointer"
                    />
                    <button
                      type="button"
                      onClick={() => setPendingImages((prev) => prev.filter((_, idx) => idx !== i))}
                      aria-label={`Remove ${img.name}`}
                      className="absolute -top-1.5 -right-1.5 h-5 w-5 rounded-full bg-slate-900 text-white flex items-center justify-center border border-white/20 hover:bg-rose-600 transition-colors"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                ))}
                <span className="text-[10px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {pendingImages.length}/{MAX_IMAGES}
                </span>
              </div>
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="px-5 py-3.5 flex items-center gap-1.5"
          >
            <input
              ref={fileInputRef}
              type="file"
              multiple
              accept="image/png,image/jpeg,image/webp,image/gif"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.length) processImageFiles(e.target.files);
                e.target.value = "";
              }}
            />

            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={pendingImages.length >= MAX_IMAGES}
              title={`Upload screenshots (up to ${MAX_IMAGES}, or drag / Ctrl+V)`}
              aria-label="Upload images"
              className="h-9 w-9 shrink-0 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 disabled:opacity-45 text-slate-600 dark:text-slate-300 flex items-center justify-center transition-colors"
            >
              <ImagePlus className="h-4 w-4" />
            </button>

            <button
              type="button"
              onClick={toggleVoiceInput}
              title={isListening ? "Stop listening" : `Voice input (${voiceLang})`}
              aria-label={isListening ? "Stop voice input" : "Start voice input"}
              className={`h-9 w-9 shrink-0 rounded-lg border flex items-center justify-center transition-colors ${
                isListening
                  ? "bg-rose-500 border-rose-500 text-white"
                  : "border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] hover:border-[#2563eb]/40 dark:hover:border-[#3b82f6]/40 text-slate-600 dark:text-slate-300"
              }`}
            >
              {isListening ? <MicOff className="h-4 w-4" /> : <Mic className="h-4 w-4" />}
            </button>

            <input
              ref={inputRef}
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onPaste={handlePaste}
              placeholder={
                isListening
                  ? "Speak now..."
                  : pendingImages.length > 0
                    ? "Ask about these screenshots..."
                    : "Ask, speak, or paste screenshot..."
              }
              className="flex-1 min-w-0 rounded-lg border border-[#d8e0ea] dark:border-white/[0.09] bg-white dark:bg-[#181d28] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500/30 focus:border-[#2563eb] dark:focus:border-[#3b82f6]"
            />

            <button
              type="submit"
              disabled={(!input.trim() && pendingImages.length === 0) || sending}
              aria-label="Send message"
              className="h-9 w-9 shrink-0 rounded-lg bg-[#2563eb] hover:bg-[#1d4ed8] dark:bg-[#3b82f6] dark:hover:bg-[#2563eb] disabled:opacity-50 disabled:cursor-not-allowed text-white flex items-center justify-center transition-colors"
            >
              <Send className="h-4 w-4" />
            </button>
          </form>
        </div>
      </div>

      {/* Click-to-Zoom Image Lightbox */}
      {lightboxUrl && (
        <div
          className="fixed inset-0 z-[60] bg-slate-950/85 backdrop-blur-sm flex items-center justify-center p-6 animate-fade-in"
          onClick={() => setLightboxUrl(null)}
        >
          <button
            type="button"
            onClick={() => setLightboxUrl(null)}
            aria-label="Close preview"
            className="absolute top-5 right-5 h-9 w-9 rounded-lg bg-white/10 hover:bg-white/20 text-white flex items-center justify-center transition-colors"
          >
            <X className="h-5 w-5" />
          </button>
          <img
            src={lightboxUrl}
            alt="Full screenshot preview"
            onClick={(e) => e.stopPropagation()}
            className="max-h-[85vh] max-w-[90vw] rounded-xl border border-white/15 shadow-2xl object-contain"
          />
        </div>
      )}
    </div>
  );
}
