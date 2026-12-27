const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HEXTET_PATTERN = /^[0-9a-f]{1,4}$/i;

function parseIpv4Octets(raw: string): readonly [number, number, number, number] | null {
  const match = IPV4_PATTERN.exec(raw);
  if (!match) {
    return null;
  }

  const o1 = Number.parseInt(match[1] ?? "", 10);
  const o2 = Number.parseInt(match[2] ?? "", 10);
  const o3 = Number.parseInt(match[3] ?? "", 10);
  const o4 = Number.parseInt(match[4] ?? "", 10);

  if (
    !Number.isSafeInteger(o1) ||
    !Number.isSafeInteger(o2) ||
    !Number.isSafeInteger(o3) ||
    !Number.isSafeInteger(o4) ||
    o1 < 0 ||
    o1 > 255 ||
    o2 < 0 ||
    o2 > 255 ||
    o3 < 0 ||
    o3 > 255 ||
    o4 < 0 ||
    o4 > 255
  ) {
    return null;
  }

  return [o1, o2, o3, o4];
}

function expandIpv6Hextets(rawIpv6: string): readonly number[] | null {
  const withoutZone = rawIpv6.split("%")[0] ?? "";
  if (!withoutZone) {
    return null;
  }

  const doubleColonIndex = withoutZone.indexOf("::");
  if (doubleColonIndex !== -1 && withoutZone.indexOf("::", doubleColonIndex + 2) !== -1) {
    return null;
  }

  const parseSegment = (segment: string): readonly number[] | null => {
    if (segment === "") {
      return [];
    }

    const parts = segment.split(":");
    const result: number[] = [];

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i] ?? "";
      if (part.includes(".")) {
        if (i !== parts.length - 1) {
          return null;
        }
        const octets = parseIpv4Octets(part);
        if (!octets) {
          return null;
        }
        result.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!HEXTET_PATTERN.test(part)) {
          return null;
        }
        result.push(Number.parseInt(part, 16));
      }
    }

    return result;
  };

  if (doubleColonIndex === -1) {
    const full = parseSegment(withoutZone);
    return full && full.length === 8 ? full : null;
  }

  const leftPart = withoutZone.slice(0, doubleColonIndex);
  const rightPart = withoutZone.slice(doubleColonIndex + 2);
  const left = parseSegment(leftPart);
  const right = parseSegment(rightPart);
  if (!left || !right) {
    return null;
  }

  const missingCount = 8 - (left.length + right.length);
  if (missingCount < 1) {
    return null;
  }

  return [...left, ...Array.from({ length: missingCount }, () => 0), ...right];
}

/**
 * Normalizes a client IP address for rate limiting and lockout buckets.
 * IPv6 addresses are aggregated to their canonical /64 network prefix so a single host
 * cannot bypass rate limits or per-IP lockouts by rotating interface-identifier bits.
 */
export function normalizeRateLimitIp(rawIp: string, fallback = "unknown"): string {
  const trimmed = rawIp.trim();
  if (!trimmed) {
    return fallback;
  }

  const unwrapped = trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1).trim() : trimmed;

  const ipv4Octets = parseIpv4Octets(unwrapped);
  if (ipv4Octets) {
    return `${ipv4Octets[0]}.${ipv4Octets[1]}.${ipv4Octets[2]}.${ipv4Octets[3]}`;
  }

  if (unwrapped.includes(":")) {
    const hextets = expandIpv6Hextets(unwrapped);
    if (hextets) {
      // Unwrap IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to canonical IPv4
      const isIpv4Mapped =
        hextets[0] === 0 &&
        hextets[1] === 0 &&
        hextets[2] === 0 &&
        hextets[3] === 0 &&
        hextets[4] === 0 &&
        hextets[5] === 0xffff;
      if (isIpv4Mapped) {
        const hi = hextets[6] ?? 0;
        const lo = hextets[7] ?? 0;
        return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
      }

      const prefix = hextets
        .slice(0, 4)
        .map((group) => group.toString(16).padStart(4, "0"))
        .join(":");
      return `${prefix}::/64`;
    }
  }

  return unwrapped.toLowerCase();
}
