import i18n from "../i18n";
// Calls BlueID's own APIs with the session cookie (same origin). State-changing calls carry the CSRF header that
// BlueID.Api requires; 401 sends the browser to the sign-in page and back.

export interface ApiError {
  code: string;
  field: string | null;
  message: string;
}

interface Envelope<T> {
  success: boolean;
  data: T | null;
  message: string | null;
  errors: ApiError[];
}

export class ApiFailure extends Error {
  constructor(
    public readonly status: number,
    public readonly errors: ApiError[],
    message: string,
  ) {
    super(message);
  }

  get code(): string {
    return this.errors[0]?.code ?? "internal_error";
  }
}

export function signInUrl(): string {
  return "/login?ReturnUrl=" + encodeURIComponent(window.location.pathname + window.location.search);
}

export async function api<T>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? "GET";
  // The API translates messages by Accept-Language: send the portal's language, not the browser's (docs/00 D80).
  const headers: Record<string, string> = { Accept: "application/json", "Accept-Language": i18n.language || "en" };
  if (method !== "GET") {
    headers["X-BlueID-CSRF"] = "1";
  }
  if (init.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (res.status === 401) {
    window.location.assign(signInUrl());
    throw new ApiFailure(401, [], "unauthorized");
  }
  const env = (await res.json().catch(() => null)) as Envelope<T> | null;
  if (!res.ok || !env || !env.success) {
    // Field errors say what is wrong with which value (slug_reserved, …); the envelope message is only the general "check the fields".
    const fieldMessages = (env?.errors ?? []).filter((e) => e.field && e.message).map((e) => e.message);
    throw new ApiFailure(res.status, env?.errors ?? [], fieldMessages.length > 0 ? fieldMessages.join(" ") : env?.message ?? res.statusText);
  }
  return env.data as T;
}

export type Status = "ACTIVE" | "DISABLED" | "DELETED";

export interface User {
  id: string;
  tenantId: string;
  userPrincipalName: string;
  displayName: string;
  givenName: string | null;
  familyName: string | null;
  mail: string | null;
  jobTitle: string | null;
  department: string | null;
  office: string | null;
  accountType: "MEMBER" | "GUEST" | "PARTNER";
  source: string;
  status: Status;
  locale: string | null;
  timeZone: string | null;
  hourCycle: "h12" | "h23" | null;
  pronouns?: string | null;
  namePronunciation?: string | null;
  /** Contract 1.41 (docs/00 D107): extension attribute values; null = none. */
  extensions?: Record<string, string | number | boolean> | null;
  createdAt: string;
  updatedAt: string;
  lastSignInAt: string | null;
}

export interface Me {
  user: User;
  tenantName: string;
  tenantDefaultLocale: string;
  isPlatform: boolean;
  permissions: string[];
  /** Contract 1.30: optional profile fields the organisation uses. */
  profileFields?: { pronouns: boolean; namePronunciation: boolean };
  /** Contract 1.87: a person of a partner working here; the organisation they came from. */
  partnerHomeTenantId?: string | null;
}

export interface SessionInfo {
  id: string;
  createdAt: string;
  lastSeenAt: string;
  ip: string | null;
  userAgent: string | null;
  amr: string[];
  current: boolean;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
  /** Only when the request asked for count=true (docs/05 8.2). */
  count?: number;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  status: string;
  type: "PLATFORM" | "CUSTOMER";
  defaultLocale: string;
  defaultTimeZone: string;
  domains: string[];
  users: number;
  dataRegion: string;
  domainVerification?: { domain: string; verified: boolean; txtName: string; txtValue: string } | null;
  invitationSentTo?: string | null;
}

/** Platform operators' tenant page (docs/00 D39). */
export interface TenantDetail {
  tenant: Tenant;
  domains: { domain: string; verified: boolean; isDefault: boolean; txtName: string; txtValue: string }[];
  users: { members: number; guests: number; disabled: number };
  subscriptions: Subscription[];
  suspensions: TenantAuditEntry[];
  audit: TenantAuditEntry[];
  deletionScheduledFor: string | null;
  /** Contract 1.80: short names it had before, oldest first. */
  formerSlugs?: string[] | null;
}

export interface TenantAuditEntry {
  at: string;
  action: string;
  actor: string | null;
  result: string;
  detail: string | null;
}

/** docs/05 7.7: what one product says about a tenant. */
export interface ProductTenantStatus {
  resource: string;
  name: string;
  state: "reported" | "not_reported";
  provisioned: boolean | null;
  activeUsers: number | null;
  storageBytes: number | null;
}

export interface PlatformCatalog {
  dataRegions: string[];
  platformDomain: string | null;
  skus: { sku: string; product: string }[];
}

// ---------------- Directory (Phase 4, docs/05 8.3) ----------------

export interface Address {
  address: string;
  type: "PRIMARY" | "ALIAS";
}

/** The directory User object (admin portal and /directory/v1). */
export interface DirectoryUser extends User {
  addresses: Address[];
  mobilePhone: string | null;
  businessPhone: string | null;
  employeeId: string | null;
  employeeHireDate?: string | null;
  employeeLeaveDate?: string | null;
  managerId: string | null;
  orgUnitId: string | null;
  usageLocation: string | null;
  licenses: string[];
  photo: { etag: string } | null;
  deletedAt: string | null;
  restoreUntil: string | null;
}

export type GroupType = "SECURITY" | "DISTRIBUTION" | "MAIL_SECURITY" | "COLLABORATION";

export interface Group {
  id: string;
  displayName: string;
  description: string | null;
  mail: string | null;
  type: GroupType;
  membership: "ASSIGNED" | "DYNAMIC";
  dynamicRule: string | null;
  visibility: "PUBLIC" | "PRIVATE";
  source: string;
  createdAt: string;
  updatedAt: string;
  addresses: Address[];
  /** Contract 1.48: the org unit whose administrators manage the group. */
  orgUnitId: string | null;
  /** Contract 1.84: null unless the group is a collaboration group. */
  allowGuests: boolean | null;
  /** Contract 1.89: the organisation's switch: guests in the group may see its content. */
  guestAccess?: boolean | null;
  /** Contract 1.86: made to hold admin roles; only a global administrator changes it. */
  isAssignableToRole: boolean;
}

export interface Member {
  type: "user" | "group";
  id: string;
  displayName: string;
  mail: string | null;
}

export interface Domain {
  id: string;
  name: string;
  unicodeName: string;
  verified: boolean;
  verifiedAt: string | null;
  isDefault: boolean;
  /** Contract 1.55: given by the platform; the fallback is the one always kept. */
  isPlatform: boolean;
  isFallback: boolean;
  federated: boolean;
  verificationRecord: string;
  /** Contract 1.21: services the domain carries ("email"); empty = identities only, mail elsewhere. */
  supportedServices: string[];
}

export interface OrgUnit {
  id: string;
  parentId: string | null;
  name: string;
}

export interface License {
  sku: string;
  resource: string | null;
  assignedVia: string[];
  /** Contract 1.54: the apps inside the SKU. */
  plans: { id: string; name: string; enabled: boolean }[];
  /** What the direct assignment turns off; null = through groups only. */
  disabledPlans: string[] | null;
}

export interface Subscription {
  sku: string;
  resource: string | null;
  seats: number;
  used: number;
  validTo: string | null;
  status: string;
  isTrial?: boolean;
  expiresSoon?: boolean;
  scheduledChanges?: ScheduledChange[];
}

/** Contract 1.50 (B-41): what happens to a subscription later; END has no id (it is the subscription's validTo). */
export interface ScheduledChange {
  id: string | null;
  kind: "SEATS" | "SKU" | "END";
  effectiveAt: string;
  seats: number | null;
  toSku: string | null;
  status: "PENDING" | "FAILED";
  failureCode: string | null;
}

export interface Resource {
  id: string;
  identifier: string;
  name: string;
  appRoles: { value: string; displayName: string }[];
  licenseSkus: string[];
}

export interface AppRoleAssignment {
  id: string;
  resourceId: string;
  role: string;
  userId: string | null;
  groupId: string | null;
  applicationId: string | null;
  principalName: string | null;
}

export interface AdminRoleAssignment {
  id: string;
  role: string;
  userId: string | null;
  userPrincipalName: string | null;
  scope: "TENANT" | "ORG_UNIT";
  orgUnitId: string | null;
  /** docs/00 D102: set on an activation of an eligible role. */
  expiresAt?: string | null;
  /** Contract 1.86: without userId = held by the group; with it = the person has the role through the group. */
  groupId?: string | null;
  groupName?: string | null;
  /** Contract 1.87: held by a person of a partner; taken back on the Partners page only. */
  partnershipId?: string | null;
  partnerName?: string | null;
}

export interface RowError {
  row: number;
  userPrincipalName: string | null;
  field: string | null;
  code: string;
  message: string;
}

export interface ImportResult {
  created: number;
  updated: number;
  errors: RowError[];
}

export interface BulkResult {
  id: string;
  ok: boolean;
  code: string | null;
  message: string | null;
}

/** Downloads a file from the API with the session cookie (export). */
export async function download(path: string, fileName: string): Promise<void> {
  const res = await fetch(path, { credentials: "same-origin", headers: { "X-BlueID-CSRF": "1" } });
  if (!res.ok) throw new ApiFailure(res.status, [], res.statusText);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}
