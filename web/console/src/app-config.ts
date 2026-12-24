import type { AuthMethodID } from "./api";

export const authMethodLabels: Record<
  AuthMethodID,
  { title: string; description: string }
> = {
  secret: {
    title: "Confidential backend",
    description: "HTTP Basic with an App Secret",
  },
  pkce: { title: "Public native browser", description: "PKCE S256" },
  public_native: {
    title: "Public native SDK",
    description: "ID token verification",
  },
};

const prohibitedSchemes = new Set([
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
]);

export const validRedirectURI = (raw: string): boolean => {
  if (
    !raw ||
    new TextEncoder().encode(raw).length > 2048 ||
    /[\p{Cc}#]/u.test(raw) ||
    /%(?![\da-fA-F]{2})/.test(raw) ||
    !raw.isWellFormed()
  )
    return false;
  const match = /^([a-zA-Z][a-zA-Z\d+.-]*):(.*)$/s.exec(raw);
  if (!match) return false;
  const [, scheme, rest] = match;
  const http =
    scheme.toLowerCase() === "http" || scheme.toLowerCase() === "https";
  if (
    !http &&
    (scheme !== scheme.toLowerCase() || prohibitedSchemes.has(scheme))
  )
    return false;
  const location = rest.split("?", 1)[0];
  if (!location.startsWith("/")) return false;
  let path = location;
  if (location.startsWith("//")) {
    const slash = location.indexOf("/", 2);
    const authority =
      slash === -1 ? location.slice(2) : location.slice(2, slash);
    path = slash === -1 ? "" : location.slice(slash);
    if (authority.includes("@") || /[\s<>"{}|\\^`]/u.test(authority))
      return false;
    if (authority.startsWith("[")) {
      if (!/^\[[^\]]+\](?::[0-9]*)?$/.test(authority)) return false;
      const host = authority.slice(1, authority.indexOf("]"));
      const zone = host.indexOf("%25");
      const address = zone === -1 ? host : host.slice(0, zone);
      if (zone === -1 && host.includes("%")) return false;
      try {
        new URL(`http://[${address}]`);
      } catch {
        return false;
      }
    } else if (
      authority.includes("%") ||
      !/^[^:]*(:[0-9]*)?$/.test(authority)
    ) {
      return false;
    }
    if (http && (!authority || authority.startsWith(":"))) return false;
    if (!http && !authority && !path) return false;
    if (!http && authority) path = "";
  } else if (http) return false;
  const unescapeBytes = (value: string) =>
    value.replace(/%([\da-fA-F]{2})/g, (_, byte: string) =>
      String.fromCharCode(parseInt(byte, 16)),
    );
  if (
    !http &&
    path &&
    (!path.startsWith("/") || unescapeBytes(path).startsWith("//"))
  )
    return false;
  if (!http && !path && !location.startsWith("//")) return false;
  const query = rest.includes("?") ? rest.slice(rest.indexOf("?") + 1) : "";
  if (query.includes(";")) return false;
  return !query
    .split("&")
    .some((part) =>
      ["code", "state", "error"].includes(
        unescapeBytes(part.split("=", 1)[0].replaceAll("+", " ")),
      ),
    );
};
