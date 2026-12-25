const dateFmt = new Intl.DateTimeFormat("en-IN", { day: "numeric", month: "short", year: "numeric" });
const timeFmt = new Intl.DateTimeFormat("en-IN", { day: "numeric", month: "short", hour: "numeric", minute: "2-digit" });

export const date = (iso: string | null | undefined) => (iso ? dateFmt.format(new Date(iso)) : "-");
export const dateTime = (iso: string | null | undefined) => (iso ? timeFmt.format(new Date(iso)) : "-");

export function ago(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 0) {
    const d = Math.ceil(-s / 86400);
    return d <= 1 ? "within a day" : `in ${d} days`;
  }
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return d === 1 ? "yesterday" : `${d} days ago`;
}

export const plural = (n: number, one: string, many = one + "s") => `${n.toLocaleString("en-IN")} ${n === 1 ? one : many}`;

export function title(s: string | null | undefined): string {
  if (!s) return "-";
  return s.charAt(0) + s.slice(1).toLowerCase().replaceAll("_", " ");
}
