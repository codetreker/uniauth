import { z } from "zod";

export const providerID = z.enum(["microsoft", "google", "github"]);
export type ProviderID = z.infer<typeof providerID>;
export const authMethodID = z.enum(["secret", "pkce", "public_native"]);
export type AuthMethodID = z.infer<typeof authMethodID>;
const timestamp = z.iso.datetime({ offset: true });
export const appSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  enabled: z.boolean(),
  redirect_uris: z.array(z.string()),
  providers: z.array(providerID),
  auth_methods: z.array(authMethodID).min(1),
  created_at: timestamp,
  updated_at: timestamp,
});
export type Application = z.infer<typeof appSchema>;
export type AppInput = Pick<
  Application,
  "name" | "enabled" | "redirect_uris" | "providers" | "auth_methods"
>;
export const secretInputSchema = z.object({
  name: z
    .string()
    .refine(
      (name) =>
        name.length > 0 &&
        new TextEncoder().encode(name).length <= 128 &&
        !/^\p{White_Space}|\p{White_Space}$/u.test(name) &&
        !/[\r\n]/.test(name),
      "Secret name must contain 1–128 UTF-8 bytes without surrounding whitespace or line breaks.",
    ),
  description: z
    .string()
    .refine(
      (description) => new TextEncoder().encode(description).length <= 4096,
      "Secret description must be at most 4096 UTF-8 bytes.",
    ),
});
export type SecretInput = z.infer<typeof secretInputSchema>;
export type CreateAppInput = AppInput & { initial_secret?: SecretInput };
const secretSchema = z.object({
  id: z.string().min(1),
  ...secretInputSchema.shape,
  created_at: timestamp,
  revoked_at: timestamp.optional(),
});
export type Secret = z.infer<typeof secretSchema>;
const issuedSchema = z.object({
  id: z.string().min(1),
  ...secretInputSchema.shape,
  secret: z.string().min(1),
  created_at: timestamp,
});
export type IssuedSecret = z.infer<typeof issuedSchema>;
const createdSchema = z.union([
  z.object({
    app: appSchema,
    secret: z.string().min(1),
    secret_id: z.string().min(1),
  }),
  z.object({
    app: appSchema,
    secret: z.never().optional(),
    secret_id: z.never().optional(),
  }),
]);
export type CreatedApp = z.infer<typeof createdSchema>;
const providerSchema = z.object({ id: providerID, available: z.boolean() });
export type Provider = z.infer<typeof providerSchema>;
export const accountSchema = z.object({
  id: z.string().min(1),
  email: z.string().nullable(),
  name: z.string().nullable(),
  avatar_url: z.string().nullable(),
  is_admin: z.boolean(),
  created_at: timestamp,
});
export type Account = z.infer<typeof accountSchema>;
const identitySchema = z.object({
  provider: providerID,
  id: z.string().min(1),
  email: z.string().nullable(),
  email_verified: z.boolean().nullable(),
  name: z.string().nullable(),
  linked_at: timestamp,
});
export type LinkedIdentity = z.infer<typeof identitySchema>;
const userSummarySchema = accountSchema
  .pick({ id: true, email: true, name: true, created_at: true })
  .extend({ app_count: z.number().int().nonnegative() });
export type UserSummary = z.infer<typeof userSummarySchema>;
const userPageSchema = z.object({
  users: z.array(userSummarySchema),
  next_cursor: z.string().min(1).nullable(),
});
export type UserPage = z.infer<typeof userPageSchema>;
const authorizationSchema = z.object({ authorization_url: z.string().url() });
export type Authorization = z.infer<typeof authorizationSchema>;
const sessionSchema = z.object({
  csrf_token: z.string().min(1),
  user: accountSchema,
});
export type Session = z.infer<typeof sessionSchema>;
const errorSchema = z.object({
  error: z.object({ code: z.string(), message: z.string().min(1) }),
});

export class APIError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
    this.name = "APIError";
  }
}

export interface ConsoleAPI {
  session: () => Promise<Session>;
  login: (provider: ProviderID) => Promise<Authorization>;
  listIdentities: () => Promise<LinkedIdentity[]>;
  linkIdentity: (provider: ProviderID) => Promise<Authorization>;
  listUsers: (cursor?: string) => Promise<UserPage>;
  logout: () => Promise<void>;
  listApps: () => Promise<Application[]>;
  listProviders: () => Promise<Provider[]>;
  createApp: (input: CreateAppInput) => Promise<CreatedApp>;
  updateApp: (id: string, input: AppInput) => Promise<Application>;
  deleteApp: (id: string) => Promise<void>;
  listSecrets: (id: string) => Promise<Secret[]>;
  createSecret: (id: string, input: SecretInput) => Promise<IssuedSecret>;
  updateSecret: (
    id: string,
    secretID: string,
    input: SecretInput,
  ) => Promise<Secret>;
  resetSecret: (id: string, secretID: string) => Promise<IssuedSecret>;
  revokeSecret: (id: string, secretID: string) => Promise<void>;
}

export const createAPI = (fetcher: typeof fetch = fetch): ConsoleAPI => {
  let csrf: string | undefined;
  const request = async (
    path: string,
    method = "GET",
    body?: unknown,
  ): Promise<unknown> => {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (method !== "GET" && csrf !== undefined) headers["X-CSRF-Token"] = csrf;
    const response = await fetcher(`/console/api${path}`, {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (response.status === 204) return undefined;
    const result: unknown = await response.json();
    if (!response.ok) {
      const { error } = errorSchema.parse(result);
      throw new APIError(response.status, error.code, error.message);
    }
    return result;
  };
  const rememberSession = (result: unknown): Session => {
    const session = sessionSchema.parse(result);
    csrf = session.csrf_token;
    return session;
  };
  const appPath = (id: string) => `/apps/${encodeURIComponent(id)}`;
  return {
    session: async () => rememberSession(await request("/session")),
    login: async (provider) =>
      authorizationSchema.parse(await request("/login", "POST", { provider })),
    listIdentities: async () =>
      z
        .object({ identities: z.array(identitySchema) })
        .parse(await request("/identities")).identities,
    linkIdentity: async (provider) =>
      authorizationSchema.parse(
        await request("/identities/link", "POST", { provider }),
      ),
    listUsers: async (cursor) =>
      userPageSchema.parse(
        await request(
          `/users${cursor === undefined ? "" : `?cursor=${encodeURIComponent(cursor)}`}`,
        ),
      ),
    logout: async () => {
      await request("/logout", "POST");
      csrf = undefined;
    },
    listApps: async () =>
      z.object({ apps: z.array(appSchema) }).parse(await request("/apps")).apps,
    listProviders: async () =>
      z
        .object({ providers: z.array(providerSchema) })
        .parse(await request("/providers")).providers,
    createApp: async (input) =>
      createdSchema.parse(await request("/apps", "POST", input)),
    updateApp: async (id, input) =>
      appSchema.parse(await request(appPath(id), "PUT", input)),
    deleteApp: async (id) => {
      await request(appPath(id), "DELETE");
    },
    listSecrets: async (id) =>
      z
        .object({ secrets: z.array(secretSchema) })
        .parse(await request(`${appPath(id)}/secrets`)).secrets,
    createSecret: async (id, input) =>
      issuedSchema.parse(
        await request(`${appPath(id)}/secrets`, "POST", input),
      ),
    updateSecret: async (id, secretID, input) =>
      secretSchema.parse(
        await request(
          `${appPath(id)}/secrets/${encodeURIComponent(secretID)}`,
          "PUT",
          input,
        ),
      ),
    resetSecret: async (id, secretID) =>
      issuedSchema.parse(
        await request(
          `${appPath(id)}/secrets/${encodeURIComponent(secretID)}/reset`,
          "POST",
        ),
      ),
    revokeSecret: async (id, secretID) => {
      await request(
        `${appPath(id)}/secrets/${encodeURIComponent(secretID)}`,
        "DELETE",
      );
    },
  };
};
