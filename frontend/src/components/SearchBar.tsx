import { Search } from "lucide-react";

export function SearchBar({
  value,
  onChange,
  placeholder = "Search…",
  ariaLabel = "Search table",
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  ariaLabel?: string;
}) {
  return (
    <div className="relative flex-1 min-w-[180px] max-w-sm">
      <Search
        className="w-3.5 h-3.5 text-soc-muted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
        aria-hidden="true"
      />
      <input
        type="search"
        aria-label={ariaLabel}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="w-full rounded border border-soc-border bg-soc-bg pl-8 pr-3 py-1.5 text-xs text-soc-text placeholder:text-soc-muted focus:outline-none focus:border-soc-cyan"
      />
    </div>
  );
}
