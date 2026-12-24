import { describe, expect, it } from "vitest";
import { validRedirectURI } from "./app-config";

describe("registered callback URI validation", () => {
  it.each([
    "myapp://auth/callback",
    "com.example.app:/oauth2redirect",
    "http://127.0.0.1/callback",
    "http://[fe80::1%25eth0]/callback",
    "http://[::1%25x%20y]/callback",
    "app://host:65536/cb",
    "app:/path?x=%ff",
    "app:///foo",
  ])("accepts %s", (uri) => {
    expect(validRedirectURI(uri)).toBe(true);
  });

  it.each([
    "http://[x]/callback",
    "app:/%2fpath",
    "app://",
    "app://?x=1",
    "javascript:/callback",
    "myapp://user@host/callback",
    "myapp:/callback#fragment",
    "myapp:/callback?state=value",
    "myapp:/callback?code=value",
    "myapp:/callback?error=value",
  ])("rejects %s", (uri) => {
    expect(validRedirectURI(uri)).toBe(false);
  });
});
