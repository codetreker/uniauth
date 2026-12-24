import { Buffer } from "node:buffer";
import { BlockList, isIP } from "node:net";

export const validText = (value: unknown, maxBytes: number): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  value.isWellFormed() &&
  Buffer.byteLength(value, "utf8") <= maxBytes;

export const requireText = (
  value: unknown,
  maxBytes: number,
  name: string,
): string => {
  if (!validText(value, maxBytes)) {
    throw new TypeError(
      `${name} must contain 1 to ${maxBytes} valid UTF-8 bytes.`,
    );
  }
  return value;
};

const loopbackAddresses = new BlockList();
loopbackAddresses.addSubnet("127.0.0.0", 8, "ipv4");
loopbackAddresses.addAddress("::1", "ipv6");

const loopback = (authority: string): boolean => {
  const host = authority.startsWith("[")
    ? authority.slice(1, authority.indexOf("]"))
    : authority.split(":", 1)[0];
  if (host === undefined) return false;
  if (host.toLowerCase() === "localhost") return true;
  const family = isIP(host);
  return (
    family !== 0 &&
    loopbackAddresses.check(host, family === 4 ? "ipv4" : "ipv6")
  );
};

const parseURL = (raw: string, name: "baseURL" | "redirectURI") => {
  if (typeof raw !== "string" || !raw.isWellFormed()) {
    throw new TypeError(`${name} must be a valid URL.`);
  }
  const parts = /^(https|http):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?$/.exec(raw);
  if (
    parts === null ||
    /[\x00-\x1f\x7f]/.test(raw) ||
    /%(?![\da-f]{2})/i.test(raw)
  ) {
    throw new TypeError(`${name} must be a valid URL without a fragment.`);
  }
  const authority = parts[2]!;
  if (authority === "" || /[@\\\s]/.test(authority)) {
    throw new TypeError(`${name} requires a host and excludes credentials.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new TypeError(`${name} must be a valid URL.`);
  }
  return { parsed, authority, path: parts[3]!, query: parts[4] };
};

export const validateBaseURL = (
  raw: string,
  allowLoopbackHTTP: boolean,
): URL => {
  const { parsed, authority, path, query } = parseURL(raw, "baseURL");
  if (
    parsed.protocol !== "https:" &&
    !(allowLoopbackHTTP && parsed.protocol === "http:" && loopback(authority))
  ) {
    throw new TypeError("baseURL requires HTTPS or enabled loopback HTTP.");
  }
  if ((path !== "" && path !== "/") || query !== undefined) {
    throw new TypeError(
      "baseURL must be an origin without a query or fragment.",
    );
  }
  return parsed;
};

const validateCustomAuthority = (authority: string): void => {
  const invalid = (): never => {
    throw new TypeError("redirectURI has an invalid authority.");
  };
  const open = authority.lastIndexOf("[");
  let zoneStart = -1;
  if (open > 0) invalid();
  if (open === 0) {
    const close = authority.lastIndexOf("]");
    if (close < 0 || !/^(:[0-9]*)?$/.test(authority.slice(close + 1)))
      invalid();
    const host = authority.slice(1, close);
    zoneStart = host.indexOf("%25");
    const address = zoneStart < 0 ? host : host.slice(0, zoneStart);
    if (
      isIP(address) !== 6 ||
      (zoneStart >= 0 && zoneStart + 3 === host.length)
    )
      invalid();
    if (zoneStart >= 0) {
      try {
        decodeURIComponent(host.slice(zoneStart + 3));
      } catch {
        invalid();
      }
      zoneStart += 1;
    }
  } else {
    const colon = authority.lastIndexOf(":");
    if (colon >= 0 && !/^:[0-9]*$/.test(authority.slice(colon))) invalid();
  }
  for (let i = 0; i < authority.length; i++) {
    const c = authority[i]!;
    if (c === "%") {
      const escaped = authority.slice(i + 1, i + 3);
      const byte = Number.parseInt(escaped, 16);
      const inZone = zoneStart >= 0 && i >= zoneStart;
      if (
        (!inZone && byte < 128 && escaped !== "25") ||
        (inZone &&
          byte < 128 &&
          byte !== 32 &&
          !/^[A-Za-z0-9\-._~!$&'()*+,;=:%\[\]<>"]$/.test(
            String.fromCharCode(byte),
          ))
      )
        invalid();
      i += 2;
    } else if (
      c.charCodeAt(0) < 128 &&
      !/^[A-Za-z0-9\-._~!$&'()*+,;=:\[\]<>"]$/.test(c)
    ) {
      invalid();
    }
  }
};

export const validateRedirectURI = (raw: string): void => {
  requireText(raw, 2048, "redirectURI");
  const match =
    /^([a-z][a-z0-9+.-]*):(?:(\/\/)([^/?#]*))?([^?#]*)(?:\?([^#]*))?$/.exec(
      raw,
    );
  if (
    match === null ||
    /[\x00-\x1f\x7f-\x9f]/.test(raw) ||
    /%(?![\da-f]{2})/i.test(raw) ||
    match[5]?.includes(";")
  ) {
    throw new TypeError("redirectURI must be a valid URL without a fragment.");
  }
  const [, scheme, authorityMarker, authority = "", path = ""] = match;
  if (
    [
      "javascript",
      "data",
      "vbscript",
      "blob",
      "file",
      "about",
      "ftp",
      "ws",
      "wss",
      "mailto",
      "tel",
    ].includes(scheme!)
  ) {
    throw new TypeError("redirectURI uses a prohibited scheme.");
  }
  if (authority.includes("@") || /\\/.test(authority)) {
    throw new TypeError(
      "redirectURI excludes credentials and invalid authority.",
    );
  }
  if (scheme === "http" || scheme === "https") {
    if (!authorityMarker || !authority || /\s/.test(authority))
      throw new TypeError("redirectURI requires a host.");
    try {
      new URL(raw);
    } catch {
      throw new TypeError("redirectURI must be a valid URL.");
    }
  } else {
    const decodedPath = path.replace(/%2f/gi, "/");
    if (
      !authority &&
      (!decodedPath.startsWith("/") || decodedPath.startsWith("//"))
    ) {
      throw new TypeError(
        "redirectURI requires an authority or absolute path.",
      );
    }
    if (authority) validateCustomAuthority(authority);
  }
  const query = new URLSearchParams(`?${match[5] ?? ""}`);
  for (const reserved of ["code", "state", "error"]) {
    if (query.has(reserved)) {
      throw new TypeError("redirectURI contains a reserved query parameter.");
    }
  }
};

export const validateCodeChallenge = (value: unknown): string => {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]{43,128}$/.test(value)) {
    throw new TypeError(
      "codeChallenge must contain 43 to 128 base64url characters.",
    );
  }
  return value;
};

export const validateCodeVerifier = (value: unknown): string => {
  if (typeof value !== "string" || !/^[A-Za-z0-9._~-]{43,128}$/.test(value)) {
    throw new TypeError(
      "codeVerifier must contain 43 to 128 unreserved characters.",
    );
  }
  return value;
};
