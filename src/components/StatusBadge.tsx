interface Props {
  variant: "pass" | "warn" | "fail" | "info";
  label: string;
}

const SYMBOL: Record<Props["variant"], string> = {
  pass: "OK",
  warn: "!",
  fail: "X",
  info: "i",
};

export function StatusBadge({ variant, label }: Props) {
  return (
    <span className={`status-pill status-${variant}`}>
      <span aria-hidden="true">{SYMBOL[variant]}</span>
      <span>{label}</span>
    </span>
  );
}
