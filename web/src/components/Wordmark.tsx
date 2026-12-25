/** The Janus mark: a portcullis, the gate that drops to close the way in. */
export function Mark({ className = "size-7" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden>
      <rect width="32" height="32" rx="7" fill="currentColor" />
      <path d="M8 7h16M8 12h16" stroke="#fff" strokeWidth="2" />
      <path d="M10 7v16l1.5 2.5L13 23V7M15 7v16l1.5 2.5L18 23V7M20 7v16l1.5 2.5L23 23V7" fill="none" stroke="#fff" strokeWidth="2" strokeLinejoin="round" />
    </svg>
  );
}

export function Wordmark({ light = false }: { light?: boolean }) {
  return (
    <span className={`inline-flex items-center gap-2.5 ${light ? "text-white" : "text-ink"}`}>
      <Mark className={`size-7 ${light ? "text-verdigris" : "text-verdigris"}`} />
      <span className="text-[1.15rem] font-bold tracking-[-0.01em]">Janus</span>
    </span>
  );
}
