export function RawJson({
  value,
  label = "Raw source JSON",
}: {
  value: unknown;
  label?: string;
}) {
  return (
    <details className="raw-json">
      <summary>{label}</summary>
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}
