export function maskValue(value: string | null | undefined): string {
  if (!value) {
    return "-";
  }
  return value.length <= 8 ? "********" : `${value.slice(0, 4)}${"*".repeat(12)}${value.slice(-4)}`;
}

export function maskHalf(value: string): string {
  if (!value) {
    return "-";
  }
  if (value.length <= 4) {
    return "*".repeat(value.length);
  }
  const visibleLength = Math.ceil(value.length / 2);
  return `${value.slice(0, visibleLength)}${"*".repeat(value.length - visibleLength)}`;
}
