export function normalizeIpInputs(values: string[]): string[] {
  return values.map((value) => value.trim()).filter(Boolean);
}

export function ipInputRows(values: string[] | null | undefined): string[] {
  const nextValues = values?.length ? values : [""];
  return nextValues.length ? nextValues : [""];
}

function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) {
      return false;
    }
    if (part.length > 1 && part.startsWith("0")) {
      return false;
    }
    const numberValue = Number(part);
    return numberValue >= 0 && numberValue <= 255;
  });
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(":") || /[^0-9a-fA-F:]/.test(value)) {
    return false;
  }
  if ((value.match(/::/g) || []).length > 1) {
    return false;
  }
  const collapsed = value.includes("::");
  const parts = value.split(":").filter(Boolean);
  if (!collapsed && parts.length !== 8) {
    return false;
  }
  if (collapsed && parts.length > 7) {
    return false;
  }
  return parts.every((part) => /^[0-9a-fA-F]{1,4}$/.test(part));
}

export function isValidIpOrCidr(value: string): boolean {
  const [address, prefix, extra] = value.trim().split("/");
  if (!address || extra !== undefined) {
    return false;
  }
  const ipv4 = isValidIpv4(address);
  const ipv6 = isValidIpv6(address);
  if (!ipv4 && !ipv6) {
    return false;
  }
  if (prefix === undefined) {
    return true;
  }
  if (!/^\d+$/.test(prefix)) {
    return false;
  }
  const prefixValue = Number(prefix);
  return ipv4 ? prefixValue >= 0 && prefixValue <= 32 : prefixValue >= 0 && prefixValue <= 128;
}

export function invalidIpValue(values: string[]): string | null {
  return normalizeIpInputs(values).find((value) => !isValidIpOrCidr(value)) ?? null;
}
