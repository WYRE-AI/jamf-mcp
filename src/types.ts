/**
 * Per-tenant Jamf Pro credentials. Jamf Pro has no shared hosted endpoint:
 * every customer is either `https://<org>.jamfcloud.com` or an on-prem
 * server, so the base URL is part of the credential. The client id/secret
 * pair is a Jamf Pro API Client (Settings > System > API Roles and Clients)
 * used for the OAuth 2.0 client_credentials grant against
 * `<baseUrl>/api/oauth/token`.
 */
export interface JamfCredentials {
  baseUrl: string;
  clientId: string;
  clientSecret: string;
}

/** Jamf rejected the API client or the access token (HTTP 400/401 on token exchange, or 401 after one retry). */
export class JamfAuthError extends Error {}

/** The API client authenticated but its API role lacks the privilege for this call (HTTP 403). */
export class JamfPermissionError extends Error {}

/** The requested object does not exist (HTTP 404). */
export class JamfNotFoundError extends Error {}

/** Jamf rate-limited the request (HTTP 429). */
export class JamfRateLimitError extends Error {
  constructor(message: string, readonly retryAfterSeconds?: number) {
    super(message);
  }
}

/** Any other non-2xx or unexpected vendor response. */
export class JamfApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}

/** Caller-supplied arguments failed validation. Never reaches Jamf. */
export class ArgumentError extends Error {}

/** The base URL is missing, malformed, a placeholder, or points somewhere this sidecar refuses to call. */
export class UnsafeBaseUrlError extends Error {}
