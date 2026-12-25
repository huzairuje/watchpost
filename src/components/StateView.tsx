interface StateViewProps {
  kind: "loading" | "empty" | "error";
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}

export function StateView({
  kind,
  title,
  description,
  actionLabel,
  onAction,
}: StateViewProps) {
  return (
    <div className="state-box" role={kind === "error" ? "alert" : "status"}>
      <h2>{title}</h2>
      <p>{description}</p>
      {actionLabel && onAction && (
        <button type="button" className="btn btn-primary" onClick={onAction}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}
