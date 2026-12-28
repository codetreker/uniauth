import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import { APIError, CallbackError, ProtocolError } from "./errors.js";
import {
  requireText,
  validText,
  validateBaseURL,
  validateCodeChallenge,
  validateCodeVerifier,
  validateRedirectURI,
} from "./validation.js";

export { APIError, CallbackError, ProtocolError } from "./errors.js";
export type { CallbackErrorCode } from "./errors.js";

export type Provider = "microsoft" | "google" | "github";

export interface Identity {
  readonly provider: Provider;
  readonly id: string;
  readonly email: string | null;
  readonly email_verified: boolean | null;
  readonly name: string | null;
  readonly avatar_url: string | null;
  /** Native JavaScript numbers can lose precision; rawJSON is authoritative. */
  readonly origin: Record<string, unknown>;
  /** The entire exact UTF-8 JSON response, including unknown envelope fields. */
  readonly rawJSON: string;
}

interface CommonClientOptions {
  readonly baseURL: string;
  readonly appID: string;
  readonly allowLoopbackHTTP?: boolean;
  readonly fetch?: typeof globalThis.fetch;
  /** Integer milliseconds from 1 through 2,147,483,647; defaults to 30,000. */
  readonly timeoutMs?: number;
}

export interface ClientOptions extends CommonClientOptions {
  readonly appSecret: string;
  readonly public?: false;
}

export interface PublicClientOptions extends CommonClientOptions {
  readonly public: true;
  readonly appSecret?: undefined;
}

export interface AuthorizationOptions {
  readonly provider: Provider;
  readonly redirectURI: string;
  readonly state: string;
  readonly codeChallenge?: string;
  readonly codeChallengeMethod?: "S256";
}

export interface RequestOptions {
  readonly signal?: AbortSignal;
}

export interface RetrieveOptions extends RequestOptions {
  readonly codeVerifier?: string;
}

export interface NativeVerifyOptions {
  readonly provider: "google" | "microsoft";
  readonly idToken: string;
  readonly nonce?: string;
  readonly accessToken?: string;
}

export interface MicrosoftNativeConfig {
  readonly clientID: string;
}

export interface GoogleNativeConfig {
  readonly webClientID: string;
  readonly iosClientID?: string;
}

export interface NativeProviders {
  readonly microsoft?: MicrosoftNativeConfig;
  readonly google?: GoogleNativeConfig;
}

export interface Discovery {
  readonly providers: Provider[];
  readonly native: NativeProviders;
}

export interface Client {
  authorizationURL(options: AuthorizationOptions): string;
  /** Sends one request. A lost response cannot be recovered by retrying. */
  retrieve(code: string, options?: RetrieveOptions): Promise<Identity>;
  providers(redirectURI: string, options?: RequestOptions): Promise<Provider[]>;
  discover(redirectURI?: string, options?: RequestOptions): Promise<Discovery>;
  verifyNative(
    request: NativeVerifyOptions,
    options?: RequestOptions,
  ): Promise<Identity>;
}

const provider = (value: unknown): value is Provider =>
  value === "microsoft" || value === "google" || value === "github";

const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const nullableText = (value: unknown): value is string | null =>
  value === null || (typeof value === "string" && value.isWellFormed());

const nullableBoolean = (value: unknown): value is boolean | null =>
  value === null || typeof value === "boolean";

const nonemptyText = (value: unknown): value is string =>
  typeof value === "string" && value.isWellFormed() && value.length > 0;

const parseNativeProviders = (
  value: unknown,
  status: number,
  requestID: string | null,
): NativeProviders => {
  const fail = (): never => {
    throw new ProtocolError(
      "The providers endpoint returned an invalid native configuration.",
      status,
      requestID,
    );
  };
  if (!object(value)) return fail();
  let microsoft: MicrosoftNativeConfig | undefined;
  if (Object.hasOwn(value, "microsoft")) {
    const entry = value.microsoft;
    if (!object(entry) || !nonemptyText(entry.client_id)) return fail();
    microsoft = { clientID: entry.client_id };
  }
  let google: GoogleNativeConfig | undefined;
  if (Object.hasOwn(value, "google")) {
    const entry = value.google;
    if (!object(entry) || !nonemptyText(entry.web_client_id)) return fail();
    if (Object.hasOwn(entry, "ios_client_id")) {
      if (!nonemptyText(entry.ios_client_id)) return fail();
      google = {
        webClientID: entry.web_client_id,
        iosClientID: entry.ios_client_id,
      };
    } else {
      google = { webClientID: entry.web_client_id };
    }
  }
  return {
    ...(microsoft === undefined ? {} : { microsoft }),
    ...(google === undefined ? {} : { google }),
  };
};

export const generateState = (): string =>
  randomBytes(32).toString("base64url");

export const generateCodeVerifier = (): string =>
  randomBytes(32).toString("base64url");

export const codeChallengeS256 = (verifier: string): string =>
  createHash("sha256")
    .update(validateCodeVerifier(verifier), "ascii")
    .digest("base64url");

/**
 * Validates decoded callback parameters. The product must atomically validate
 * and consume its browser-bound pending state before calling retrieve.
 */
export const parseCallback = (
  query: URLSearchParams,
  expectedState: string,
): string => {
  const states = query.getAll("state");
  if (
    states.length !== 1 ||
    !validText(states[0], 2048) ||
    !validText(expectedState, 2048)
  ) {
    throw new CallbackError("invalid_callback");
  }
  if (states[0] !== expectedState) throw new CallbackError("state_mismatch");

  const codes = query.getAll("code");
  const errors = query.getAll("error");
  if (codes.length === 1 && errors.length === 0 && validText(codes[0], 512)) {
    return codes[0];
  }
  if (errors.length === 1 && codes.length === 0 && validText(errors[0], 256)) {
    const code = errors[0];
    if (
      code === "provider_denied" ||
      code === "provider_failed" ||
      code === "capacity_exceeded"
    ) {
      throw new CallbackError(code);
    }
  }
  throw new CallbackError("invalid_callback");
};

const responseJSON = async (
  response: Response,
  endpoint: string,
  limit?: number,
): Promise<{ parsed: unknown; rawJSON: string }> => {
  const status = response.status;
  const requestID = response.headers.get("X-Request-ID");
  const fail = (message: string): never => {
    throw new ProtocolError(message, status, requestID);
  };

  // Read failures remain the original transport error; parse diagnostics must
  // never retain credentials, result codes, or identity JSON from the body.
  let bytes: ArrayBuffer | Uint8Array;
  if (limit === undefined || response.body === null) {
    bytes = await response.arrayBuffer();
  } else {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > limit) {
          void reader.cancel().catch(() => {});
          return fail(
            `The ${endpoint} endpoint returned an oversized response.`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    bytes = Buffer.concat(chunks, size);
  }
  if (
    response.redirected ||
    (status !== 200 && (status < 400 || status > 599))
  ) {
    return fail(`The ${endpoint} endpoint returned an unexpected HTTP status.`);
  }
  const contentType = response.headers.get("Content-Type");
  if (
    contentType?.split(";", 1)[0]?.trim().toLowerCase() !== "application/json"
  ) {
    return fail(`The ${endpoint} endpoint did not return application/json.`);
  }

  let rawJSON: string;
  let parsed: unknown;
  try {
    rawJSON = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
    parsed = JSON.parse(rawJSON);
  } catch {
    return fail(`The ${endpoint} endpoint returned invalid JSON.`);
  }
  if (status !== 200) {
    if (
      !object(parsed) ||
      !object(parsed.error) ||
      typeof parsed.error.code !== "string" ||
      !parsed.error.code.isWellFormed() ||
      parsed.error.code.length === 0 ||
      typeof parsed.error.message !== "string" ||
      !parsed.error.message.isWellFormed() ||
      parsed.error.message.length === 0
    ) {
      return fail(
        `The ${endpoint} endpoint returned an invalid error response.`,
      );
    }
    throw new APIError(
      status,
      parsed.error.code,
      parsed.error.message,
      requestID,
    );
  }
  return { parsed, rawJSON };
};

const decodeResponse = async (
  response: Response,
  endpoint: string,
): Promise<Identity> => {
  const { parsed, rawJSON } = await responseJSON(response, endpoint);
  const fail = (message: string): never => {
    throw new ProtocolError(
      message,
      response.status,
      response.headers.get("X-Request-ID"),
    );
  };
  if (
    !object(parsed) ||
    !provider(parsed.provider) ||
    typeof parsed.id !== "string" ||
    !parsed.id.isWellFormed() ||
    parsed.id.length === 0 ||
    !nullableText(parsed.email) ||
    !nullableBoolean(parsed.email_verified) ||
    !nullableText(parsed.name) ||
    !nullableText(parsed.avatar_url) ||
    !object(parsed.origin)
  ) {
    return fail(
      `The ${endpoint} endpoint returned an invalid identity envelope.`,
    );
  }
  return {
    provider: parsed.provider,
    id: parsed.id,
    email: parsed.email,
    email_verified: parsed.email_verified,
    name: parsed.name,
    avatar_url: parsed.avatar_url,
    origin: parsed.origin,
    rawJSON,
  };
};

export const createClient = (
  options: ClientOptions | PublicClientOptions,
): Client => {
  const appID = requireText(options.appID, 128, "appID");
  if (appID.includes(":"))
    throw new TypeError("appID must not contain a colon.");
  if (options.public !== undefined && typeof options.public !== "boolean") {
    throw new TypeError("public must be a boolean.");
  }
  if (options.public === true && options.appSecret !== undefined) {
    throw new TypeError("public clients cannot use appSecret.");
  }
  const secret =
    options.public === true
      ? undefined
      : requireText(options.appSecret, 512, "appSecret");
  const allowLoopbackHTTP =
    options.allowLoopbackHTTP === undefined ? false : options.allowLoopbackHTTP;
  if (typeof allowLoopbackHTTP !== "boolean") {
    throw new TypeError("allowLoopbackHTTP must be a boolean.");
  }
  const baseURL = validateBaseURL(options.baseURL, allowLoopbackHTTP);
  const fetcher =
    options.fetch === undefined ? globalThis.fetch : options.fetch;
  if (typeof fetcher !== "function")
    throw new TypeError("fetch must be a function.");
  const timeoutMs =
    options.timeoutMs === undefined ? 30_000 : options.timeoutMs;
  if (
    !Number.isInteger(timeoutMs) ||
    timeoutMs <= 0 ||
    timeoutMs > 2_147_483_647
  ) {
    throw new TypeError(
      "timeoutMs must be a positive integer up to 2147483647.",
    );
  }
  const authorization =
    secret === undefined
      ? undefined
      : `Basic ${Buffer.from(`${appID}:${secret}`, "utf8").toString("base64")}`;
  const post = (
    path: string,
    body: Record<string, string>,
    signal?: AbortSignal,
  ) => {
    const timeout = AbortSignal.timeout(timeoutMs);
    return fetcher(new URL(path, baseURL).href, {
      method: "POST",
      headers: {
        ...(authorization === undefined
          ? {}
          : { Authorization: authorization }),
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(
        authorization === undefined ? { app_id: appID, ...body } : body,
      ),
      redirect: "manual",
      signal:
        signal === undefined ? timeout : AbortSignal.any([signal, timeout]),
    });
  };

  const fetchDiscovery = async (
    redirectURI: string | undefined,
    requireNative: boolean,
    { signal }: RequestOptions = {},
  ): Promise<Discovery> => {
    if (redirectURI !== undefined) {
      validateRedirectURI(redirectURI);
    } else if (authorization !== undefined) {
      throw new TypeError("redirectURI is required for confidential clients.");
    }
    const response = await post(
      "/auth/providers",
      redirectURI === undefined ? {} : { redirect_uri: redirectURI },
      signal,
    );
    const { parsed } = await responseJSON(response, "providers", 16 * 1024);
    const requestID = response.headers.get("X-Request-ID");
    if (
      !object(parsed) ||
      !Array.isArray(parsed.providers) ||
      !parsed.providers.every(provider) ||
      new Set(parsed.providers).size !== parsed.providers.length
    ) {
      throw new ProtocolError(
        "The providers endpoint returned an invalid provider list.",
        response.status,
        requestID,
      );
    }
    const providers = parsed.providers as Provider[];
    if (!requireNative) return { providers, native: {} };
    if (!Object.hasOwn(parsed, "native")) {
      throw new ProtocolError(
        "The providers endpoint returned an invalid native configuration.",
        response.status,
        requestID,
      );
    }
    return {
      providers,
      native: parseNativeProviders(parsed.native, response.status, requestID),
    };
  };

  return Object.freeze({
    authorizationURL: ({
      provider: name,
      redirectURI,
      state,
      codeChallenge,
      codeChallengeMethod,
    }: AuthorizationOptions) => {
      if (!provider(name)) throw new TypeError("provider is unsupported.");
      validateRedirectURI(redirectURI);
      requireText(state, 2048, "state");
      if (codeChallenge !== undefined || codeChallengeMethod !== undefined) {
        validateCodeChallenge(codeChallenge);
        if (codeChallengeMethod !== "S256")
          throw new TypeError("codeChallengeMethod must be S256.");
      }
      if (authorization === undefined && codeChallenge === undefined) {
        throw new TypeError("public clients require a code challenge.");
      }
      const url = new URL("/auth/authorize", baseURL);
      url.searchParams.set("app_id", appID);
      url.searchParams.set("provider", name);
      url.searchParams.set("redirect_uri", redirectURI);
      url.searchParams.set("state", state);
      if (codeChallenge !== undefined) {
        url.searchParams.set("code_challenge", codeChallenge);
        url.searchParams.set("code_challenge_method", "S256");
      }
      return url.href;
    },
    retrieve: async (
      code: string,
      { signal, codeVerifier }: RetrieveOptions = {},
    ) => {
      requireText(code, 512, "code");
      if (codeVerifier !== undefined || authorization === undefined)
        validateCodeVerifier(codeVerifier);
      const body = {
        code,
        ...(codeVerifier === undefined ? {} : { code_verifier: codeVerifier }),
      };
      return decodeResponse(await post("/auth/result", body, signal), "result");
    },
    providers: async (redirectURI: string, options?: RequestOptions) => {
      validateRedirectURI(redirectURI);
      return (await fetchDiscovery(redirectURI, false, options)).providers;
    },
    discover: (redirectURI?: string, options?: RequestOptions) =>
      fetchDiscovery(redirectURI, true, options),
    verifyNative: async (
      { provider: name, idToken, nonce, accessToken }: NativeVerifyOptions,
      { signal }: RequestOptions = {},
    ) => {
      if (name !== "google" && name !== "microsoft")
        throw new TypeError("provider is unsupported for native verification.");
      requireText(idToken, 8192, "idToken");
      if (nonce !== undefined) requireText(nonce, 512, "nonce");
      if (accessToken !== undefined) {
        requireText(accessToken, 4096, "accessToken");
        if (name === "google")
          throw new TypeError("accessToken is unsupported for Google.");
      }
      const body = {
        provider: name,
        id_token: idToken,
        ...(nonce === undefined ? {} : { nonce }),
        ...(accessToken === undefined ? {} : { access_token: accessToken }),
      };
      return decodeResponse(await post("/auth/native", body, signal), "native");
    },
  });
};
