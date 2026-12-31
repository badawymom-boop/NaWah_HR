import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { z } from 'zod';
import { and, asc, desc, eq, gte, lt, sql } from 'drizzle-orm';
import { createServer as createViteServer } from 'vite';
import { db } from './src/db/index.ts';
import {
  alerts,
  attendanceEvents,
  auditLogs,
  biometricDevices,
  branches,
  countryPolicies,
  departments,
  employeePortalSessions,
  employeeRegistrationRequests,
  employees,
  leaveBalances,
  loans,
  payrollItems,
  payrollRuns,
  requests,
  shifts,
  subscriptionPlans,
  tenantMemberships,
  tenants,
  users,
  whatsappMessages,
} from './src/db/schema.ts';
import {
  checkEmployeeQuota,
  checkUserQuota,
  requireAuth,
  requireRole,
  requireSuperAdmin,
  requireTenant,
  type AuthRequest,
} from './src/server/authMiddleware.ts';
import { ensureCountriesSeeded } from './src/server/seedCountries.ts';
import {
  decryptPii,
  encryptPii,
  encryptSecret,
  generateApiToken,
  generateInviteCode,
  generateOtp6,
  hashPortalPin,
  hashSha256,
  hmacBlindIndex,
  isPersistentEncryptionConfigured,
  safeCompareHex,
  verifyMetaWebhookSignature,
} from './src/server/crypto.ts';
import { securityHeadersMiddleware } from './src/server/securityHeaders.ts';
import { resolveWhatsAppCredentials, sendWhatsAppTemplateMessage } from './src/server/whatsapp.ts';
import { runSmartAlertScan, writeAuditLog } from './src/server/alerts.ts';
import { loadOptionalSampleData } from './src/server/demoSeeder.ts';
import {
  calculateEndOfServiceSettlement,
  calculateMonthlyPayroll,
  getLocalMinutesInTimezone,
  majorToMinor,
} from './src/shared/policyEngine.ts';
import { evaluateTenantSubscription } from './src/shared/saasPlans.ts';
import { attendanceRouter } from './src/server/routes/attendanceBiometric.ts';
import { employeePortalRouter } from './src/server/routes/employeePortal.ts';
import { reportsImportRouter } from './src/server/routes/reportsImport.ts';
import { saasAdminRouter, seedSaasPlans } from './src/server/routes/saasAdmin.ts';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.set('trust proxy', 1);

// Capture raw body for Meta WhatsApp Webhook HMAC verification + plain text for ZKTeco ADMS
app.use(
  express.json({
    limit: '12mb',
    verify: (req, _res, buf) => {
      (req as unknown as { rawBody?: Buffer }).rawBody = buf;
    },
  })
);
app.use(express.text({ type: 'text/plain', limit: '4mb' }));

// Hardened Security Headers + Structured Request Logging
app.use(securityHeadersMiddleware);

// Lazy country seed middleware on API calls
app.use('/api', async (_req, _res, next) => {
  await ensureCountriesSeeded();
  next();
});

// Health Check (no DB query probe)
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'nawah-hr', persistentEncryption: isPersistentEncryptionConfigured() });
});

// Mount Biometric + Attendance + Employee Mobile Portal + 4-Format Import/Export + SaaS Super Admin Routers
app.use(attendanceRouter);
app.use(employeePortalRouter);
app.use(reportsImportRouter);
app.use(saasAdminRouter);

// --- Meta WhatsApp Business Cloud API Webhooks ---
app.get('/api/v1/webhooks/whatsapp', (req, res) => {
  const mode = String(req.query['hub.mode'] || '');
  const token = String(req.query['hub.verify_token'] || '');
  const challenge = String(req.query['hub.challenge'] || '');
  const expected = process.env['WHATSAPP_VERIFY_TOKEN'] || '';
  if (mode === 'subscribe' && expected && safeCompareHex(token, expected)) {
    res.status(200).send(challenge);
    return;
  }
  res.status(403).send('Verification failed');
});

app.post('/api/v1/webhooks/whatsapp', async (req, res) => {
  const appSecret = process.env['WHATSAPP_APP_SECRET'] || '';
  const signature = req.headers['x-hub-signature-256'] as string | undefined;
  const rawBody = (req as unknown as { rawBody?: Buffer }).rawBody;

  if (appSecret && rawBody && !verifyMetaWebhookSignature(rawBody, signature, appSecret)) {
    res.status(401).json({ error: 'Invalid Meta signature' });
    return;
  }

  try {
    const entries = Array.isArray(req.body?.entry) ? req.body.entry : [];
    for (const entry of entries) {
      const changes = Array.isArray(entry?.changes) ? entry.changes : [];
      for (const ch of changes) {
        const statuses = Array.isArray(ch?.value?.statuses) ? ch.value.statuses : [];
        for (const st of statuses) {
          if (!st?.id || !st?.status) continue;
          const mapped = String(st.status).toUpperCase();
          if (['SENT', 'DELIVERED', 'READ', 'FAILED'].includes(mapped)) {
            await db
              .update(whatsappMessages)
              .set({ status: mapped, updatedAt: new Date() })
              .where(eq(whatsappMessages.metaMessageId, String(st.id)));
          }
        }
      }
    }
    res.status(200).json({ ok: true });
  } catch (err) {
    console.error('WhatsApp webhook processing failed:', err);
    res.status(500).json({ error: 'Webhook processing error' });
  }
});

// --- Public Country List (All 22 Arab States) ---
app.get('/api/v1/countries', async (_req, res) => {
  try {
    const rows = await db.select().from(countryPolicies).orderBy(countryPolicies.nameEn);
    res.json({ countries: rows });
  } catch (err) {
    console.error('Countries load failed:', err);
    res.status(500).json({ error: 'Failed to load Arab country policies.' });
  }
});

// --- Public First-Time Employee Self-Registration via WhatsApp OTP ---
app.get('/api/v1/public/invite/:inviteCode', async (req, res) => {
  try {
    const code = String(req.params.inviteCode || '').trim().toUpperCase();
    const [tenant] = await db
      .select({
        id: tenants.id,
        name: tenants.name,
        countryCode: tenants.countryCode,
        inviteCode: tenants.inviteCode,
      })
      .from(tenants)
      .where(eq(tenants.inviteCode, code))
      .limit(1);
    if (!tenant) {
      res.status(404).json({ error: 'Invalid company invite code.' });
      return;
    }
    const branchRows = await db
      .select({ id: branches.id, name: branches.name })
      .from(branches)
      .where(eq(branches.tenantId, tenant.id));
    const deptRows = await db
      .select({ id: departments.id, name: departments.name })
      .from(departments)
      .where(eq(departments.tenantId, tenant.id));
    res.json({ tenant, branches: branchRows, departments: deptRows });
  } catch (err) {
    console.error('Invite lookup failed:', err);
    res.status(500).json({ error: 'Failed to look up company invite.' });
  }
});

const publicRegSchema = z.object({
  inviteCode: z.string().min(4).max(20),
  fullName: z.string().min(2).max(120),
  phoneE164: z.string().regex(/^\+?[0-9]{8,15}$/),
  email: z.string().email().optional().or(z.literal('')),
  nationalId: z.string().min(5).max(40),
  idType: z.enum(['NATIONAL_ID', 'IQAMA', 'PASSPORT']).default('NATIONAL_ID'),
  jobTitleRequested: z.string().max(100).optional(),
  requestedBranchId: z.number().int().positive().nullable().optional(),
  requestedDepartmentId: z.number().int().positive().nullable().optional(),
});

app.post('/api/v1/public/register', async (req, res) => {
  const parsed = publicRegSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid registration data', details: parsed.error.flatten() });
    return;
  }
  try {
    const d = parsed.data;
    const [tenant] = await db
      .select()
      .from(tenants)
      .where(eq(tenants.inviteCode, d.inviteCode.trim().toUpperCase()))
      .limit(1);
    if (!tenant) {
      res.status(404).json({ error: 'Invalid company invite code.' });
      return;
    }
    const otp = generateOtp6();
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);
    const normalizedPhone = d.phoneE164.startsWith('+') ? d.phoneE164 : `+${d.phoneE164}`;

    const [created] = await db
      .insert(employeeRegistrationRequests)
      .values({
        tenantId: tenant.id,
        fullName: d.fullName.trim(),
        phoneE164: normalizedPhone,
        email: d.email || '',
        nationalId: encryptPii(d.nationalId.trim()),
        idType: d.idType,
        jobTitleRequested: d.jobTitleRequested || '',
        requestedBranchId: d.requestedBranchId ?? null,
        requestedDepartmentId: d.requestedDepartmentId ?? null,
        otpHash: hashSha256(`${normalizedPhone}:${otp}`),
        otpExpiresAt: expiresAt,
        status: 'PENDING_PHONE_OTP',
      })
      .returning();

    const waResult = await sendWhatsAppTemplateMessage({
      tenantId: tenant.id,
      recipientPhone: normalizedPhone,
      templateName: 'employee_otp_verify',
      language: 'ar',
      bodyParams: [d.fullName.trim(), otp, '5'],
      relatedEntityType: 'onboarding',
      relatedEntityId: String(created.id),
    });

    await db
      .update(employeeRegistrationRequests)
      .set({ whatsappDeliveryState: waResult.status })
      .where(eq(employeeRegistrationRequests.id, created.id));

    res.status(201).json({
      registrationId: created.id,
      phoneE164: normalizedPhone,
      whatsappStatus: waResult.status,
      expiresAt,
      message:
        waResult.status === 'SENT'
          ? 'تم إرسال رمز التحقق عبر واتساب إلى رقمك.'
          : 'تم إنشاء الطلب. ربط Meta WhatsApp غير مفعّل حاليًا في المتغيرات البيئية؛ ويمكن للإدارة مراجعة الطلب.',
    });
  } catch (err) {
    console.error('Public registration failed:', err);
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/v1/public/register/verify-otp', async (req, res) => {
  const parsed = z.object({
    registrationId: z.number().int().positive(),
    otp: z.string().regex(/^[0-9]{6}$/),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid OTP format.' });
    return;
  }
  try {
    const [reg] = await db
      .select()
      .from(employeeRegistrationRequests)
      .where(eq(employeeRegistrationRequests.id, parsed.data.registrationId))
      .limit(1);
    if (!reg) {
      res.status(404).json({ error: 'Registration request not found.' });
      return;
    }
    if (reg.otpAttempts >= 5) {
      res.status(429).json({ error: 'Too many OTP attempts.' });
      return;
    }
    if (new Date() > new Date(reg.otpExpiresAt)) {
      res.status(400).json({ error: 'OTP expired.' });
      return;
    }
    const candidateHash = hashSha256(`${reg.phoneE164}:${parsed.data.otp}`);
    if (!safeCompareHex(candidateHash, reg.otpHash)) {
      await db
        .update(employeeRegistrationRequests)
        .set({ otpAttempts: reg.otpAttempts + 1 })
        .where(eq(employeeRegistrationRequests.id, reg.id));
      res.status(400).json({ error: 'Incorrect OTP code.' });
      return;
    }

    await db
      .update(employeeRegistrationRequests)
      .set({ status: 'PENDING_ADMIN_APPROVAL', otpVerifiedAt: new Date() })
      .where(eq(employeeRegistrationRequests.id, reg.id));

    await runSmartAlertScan(reg.tenantId).catch(() => undefined);
    res.json({ ok: true, status: 'PENDING_ADMIN_APPROVAL' });
  } catch (err) {
    console.error('OTP verify failed:', err);
    res.status(500).json({ error: 'OTP verification failed.' });
  }
});

// --- Authenticated User & Multi-Tenant Workspace Endpoints ---
app.get('/api/v1/me', requireAuth, async (req: AuthRequest, res) => {
  try {
    const memberships = await db
      .select({
        membershipId: tenantMemberships.id,
        tenantId: tenantMemberships.tenantId,
        role: tenantMemberships.role,
        scopeType: tenantMemberships.scopeType,
        tenantName: tenants.name,
        countryCode: tenants.countryCode,
        currencyCode: tenants.currencyCode,
        currencyDecimals: tenants.currencyDecimals,
        inviteCode: tenants.inviteCode,
        weekendDays: tenants.weekendDays,
        policyConfirmedAt: tenants.policyConfirmedAt,
        settings: tenants.settings,
        subscriptionPlanCode: tenants.subscriptionPlanCode,
        subscriptionStatus: tenants.subscriptionStatus,
        maxEmployees: tenants.maxEmployees,
        maxUsers: tenants.maxUsers,
        trialStartsAt: tenants.trialStartsAt,
        trialEndsAt: tenants.trialEndsAt,
        subscriptionStartsAt: tenants.subscriptionStartsAt,
        subscriptionEndsAt: tenants.subscriptionEndsAt,
        billingCycle: tenants.billingCycle,
        customPriceUsd: tenants.customPriceUsd,
        isSuspended: tenants.isSuspended,
        suspendedReason: tenants.suspendedReason,
        createdAt: tenants.createdAt,
      })
      .from(tenantMemberships)
      .innerJoin(tenants, eq(tenantMemberships.tenantId, tenants.id))
      .where(and(eq(tenantMemberships.userId, req.dbUser!.id), eq(tenantMemberships.isActive, true)));

    const workspaces = memberships.map((m) => ({
      membershipId: m.membershipId,
      tenantId: m.tenantId,
      role: m.role,
      scopeType: m.scopeType,
      tenantName: m.tenantName,
      countryCode: m.countryCode,
      currencyCode: m.currencyCode,
      currencyDecimals: m.currencyDecimals,
      inviteCode: m.inviteCode,
      weekendDays: m.weekendDays,
      policyConfirmedAt: m.policyConfirmedAt,
      settings: m.settings,
      subscription: evaluateTenantSubscription(m),
    }));

    res.json({
      user: {
        id: req.dbUser!.id,
        email: req.dbUser!.email,
        displayName: req.dbUser!.displayName,
        avatarUrl: req.dbUser!.avatarUrl,
        preferredLang: req.dbUser!.preferredLang,
        isSuperAdmin: Boolean(req.dbUser!.isSuperAdmin),
      },
      workspaces,
    });
  } catch (err) {
    console.error('/api/v1/me failed:', err);
    res.status(500).json({ error: 'Failed to load profile.' });
  }
});

const createTenantSchema = z.object({
  name: z.string().min(2).max(120),
  countryCode: z.string().length(2),
  defaultLang: z.enum(['ar', 'en', 'fr']).optional(),
  ownerName: z.string().max(120).optional(),
  companyPhone: z.string().max(40).optional(),
  industry: z.string().max(80).optional(),
  approxEmployeeCount: z.string().max(40).optional(),
  loadDemoData: z.boolean().optional(),
});

app.post('/api/v1/tenants', requireAuth, async (req: AuthRequest, res) => {
  const parsed = createTenantSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid company data', details: parsed.error.flatten() });
    return;
  }
  try {
    const code = parsed.data.countryCode.toUpperCase();
    const [country] = await db
      .select()
      .from(countryPolicies)
      .where(eq(countryPolicies.countryCode, code))
      .limit(1);
    if (!country) {
      res.status(400).json({ error: 'Unsupported Arab country code.' });
      return;
    }

    // Load platform 14-day free trial plan defaults (editable by Platform Super Admin)
    const [trialPlan] = await db
      .select()
      .from(subscriptionPlans)
      .where(eq(subscriptionPlans.code, 'TRIAL_14'))
      .limit(1);
    const trialDays = trialPlan?.trialDays && trialPlan.trialDays > 0 ? trialPlan.trialDays : 14;
    const now = new Date();
    const trialEndsAt = new Date(now.getTime() + trialDays * 86400_000);

    const slug = `${code.toLowerCase()}-${Date.now().toString(36)}`;
    const inviteCode = generateInviteCode();
    const cleanPhone = (parsed.data.companyPhone || '').trim();
    const [tenant] = await db
      .insert(tenants)
      .values({
        name: parsed.data.name.trim(),
        slug,
        inviteCode,
        countryCode: country.countryCode,
        currencyCode: country.currencyCode,
        currencyDecimals: country.currencyDecimals,
        timezone: country.timezone,
        weekendDays: country.weekendDays,
        defaultLang: parsed.data.defaultLang || 'ar',
        settings: {
          ramadanActive: false,
          autoFlagRiskThreshold: 40,
          hardRejectRiskThreshold: 75,
          approvalSlaHours: 48,
          allowOfflineQueue: true,
          adminAlertPhone: cleanPhone,
          enforceEmployeeIpBinding: true,
          ownerName: (parsed.data.ownerName || req.dbUser?.displayName || '').trim(),
          companyPhone: cleanPhone,
          industry: (parsed.data.industry || '').trim(),
          approxEmployeeCount: (parsed.data.approxEmployeeCount || '').trim(),
        },
        subscriptionPlanCode: trialPlan?.code || 'TRIAL_14',
        subscriptionStatus: 'TRIALING',
        maxEmployees: trialPlan?.maxEmployees ?? 25,
        maxUsers: trialPlan?.maxUsers ?? 10,
        trialStartsAt: now,
        trialEndsAt,
      })
      .returning();

    await db.insert(tenantMemberships).values({
      tenantId: tenant.id,
      userId: req.dbUser!.id,
      role: 'TENANT_OWNER',
      scopeType: 'ALL_TENANT',
    });

    if (parsed.data.loadDemoData) {
      await loadOptionalSampleData(tenant.id);
    }

    await writeAuditLog({
      tenantId: tenant.id,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: 'TENANT_OWNER',
      action: 'TENANT_CREATED',
      entityType: 'tenant',
      entityId: tenant.id,
      afterJson: { name: tenant.name, countryCode: tenant.countryCode, currencyCode: tenant.currencyCode },
    });

    res.status(201).json({ tenant });
  } catch (err) {
    console.error('Create tenant failed:', err);
    res.status(500).json({ error: 'Failed to create company workspace.' });
  }
});

// Load optional demo dataset inside current tenant
app.post('/api/v1/tenants/load-demo', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  try {
    const result = await loadOptionalSampleData(req.tenantId!);
    res.json({ ok: true, ...result });
  } catch (err) {
    console.error('Load demo data failed:', err);
    res.status(500).json({ error: 'Failed to load sample dataset.' });
  }
});

// Update Tenant Country / Settings (dynamically switches currency, weekend, timezone & labor laws!)
app.patch('/api/v1/tenants/settings', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    name: z.string().min(2).max(120).optional(),
    countryCode: z.string().length(2).optional(),
    confirmStatutoryPolicy: z.boolean().optional(),
    weekendDays: z.array(z.number().int().min(0).max(6)).max(6).optional(),
    ramadanActive: z.boolean().optional(),
    autoFlagRiskThreshold: z.number().int().min(10).max(90).optional(),
    hardRejectRiskThreshold: z.number().int().min(40).max(100).optional(),
    adminAlertPhone: z.string().regex(/^\+?[0-9]{8,15}$/).or(z.literal('')).optional(),
    enforceEmployeeIpBinding: z.boolean().optional(),
    ownerName: z.string().max(120).optional(),
    companyPhone: z.string().max(32).optional(),
    industry: z.string().max(64).optional(),
    approxEmployeeCount: z.string().max(32).optional(),
  }).safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid settings update' });
    return;
  }
  try {
    const current = req.tenant!;
    const updates: Record<string, unknown> = { updatedAt: new Date() };
    if (parsed.data.name) updates['name'] = parsed.data.name.trim();

    if (parsed.data.countryCode && parsed.data.countryCode.toUpperCase() !== current.countryCode) {
      const [country] = await db
        .select()
        .from(countryPolicies)
        .where(eq(countryPolicies.countryCode, parsed.data.countryCode.toUpperCase()))
        .limit(1);
      if (!country) {
        res.status(400).json({ error: 'Unsupported country code' });
        return;
      }
      updates['countryCode'] = country.countryCode;
      updates['currencyCode'] = country.currencyCode;
      updates['currencyDecimals'] = country.currencyDecimals;
      updates['timezone'] = country.timezone;
      updates['weekendDays'] = country.weekendDays;
      // Require fresh admin confirmation after switching country laws
      updates['policyConfirmedAt'] = null;
      updates['policyConfirmedBy'] = null;
    }

    if (parsed.data.confirmStatutoryPolicy) {
      updates['policyConfirmedAt'] = new Date();
      updates['policyConfirmedBy'] = req.dbUser!.email;
    }

    if (parsed.data.weekendDays) {
      updates['weekendDays'] = Array.from(new Set(parsed.data.weekendDays)).sort((a, b) => a - b);
    }

    if (
      parsed.data.ramadanActive !== undefined ||
      parsed.data.autoFlagRiskThreshold !== undefined ||
      parsed.data.hardRejectRiskThreshold !== undefined ||
      parsed.data.adminAlertPhone !== undefined ||
      parsed.data.enforceEmployeeIpBinding !== undefined ||
      parsed.data.ownerName !== undefined ||
      parsed.data.companyPhone !== undefined ||
      parsed.data.industry !== undefined ||
      parsed.data.approxEmployeeCount !== undefined
    ) {
      const cleanedPhone = parsed.data.adminAlertPhone !== undefined
        ? (parsed.data.adminAlertPhone.trim()
            ? (parsed.data.adminAlertPhone.trim().startsWith('+')
                ? parsed.data.adminAlertPhone.trim()
                : `+${parsed.data.adminAlertPhone.trim()}`)
            : '')
        : undefined;
      updates['settings'] = {
        ...(current.settings || {}),
        ...(parsed.data.ramadanActive !== undefined ? { ramadanActive: parsed.data.ramadanActive } : {}),
        ...(parsed.data.autoFlagRiskThreshold !== undefined ? { autoFlagRiskThreshold: parsed.data.autoFlagRiskThreshold } : {}),
        ...(parsed.data.hardRejectRiskThreshold !== undefined ? { hardRejectRiskThreshold: parsed.data.hardRejectRiskThreshold } : {}),
        ...(cleanedPhone !== undefined ? { adminAlertPhone: cleanedPhone } : {}),
        ...(parsed.data.enforceEmployeeIpBinding !== undefined ? { enforceEmployeeIpBinding: parsed.data.enforceEmployeeIpBinding } : {}),
        ...(parsed.data.ownerName !== undefined ? { ownerName: parsed.data.ownerName.trim() } : {}),
        ...(parsed.data.companyPhone !== undefined ? { companyPhone: parsed.data.companyPhone.trim() } : {}),
        ...(parsed.data.industry !== undefined ? { industry: parsed.data.industry.trim() } : {}),
        ...(parsed.data.approxEmployeeCount !== undefined ? { approxEmployeeCount: parsed.data.approxEmployeeCount.trim() } : {}),
      };
    }

    const [updated] = await db
      .update(tenants)
      .set(updates)
      .where(eq(tenants.id, current.id))
      .returning();

    await writeAuditLog({
      tenantId: current.id,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'TENANT_SETTINGS_UPDATED',
      entityType: 'tenant',
      entityId: current.id,
      beforeJson: { countryCode: current.countryCode, currencyCode: current.currencyCode },
      afterJson: { countryCode: updated.countryCode, currencyCode: updated.currencyCode },
    });

    res.json({ tenant: updated });
  } catch (err) {
    console.error('Settings update failed:', err);
    res.status(500).json({ error: 'Failed to update settings.' });
  }
});

// Dashboard Overview KPIs
app.get('/api/v1/dashboard', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const tid = req.tenantId!;
    const [countryPolicy] = await db
      .select()
      .from(countryPolicies)
      .where(eq(countryPolicies.countryCode, req.tenant!.countryCode))
      .limit(1);

    const [empCount] = await db.select({ c: sql<number>`count(*)::int` }).from(employees).where(eq(employees.tenantId, tid));
    const [pendingReq] = await db.select({ c: sql<number>`count(*)::int` }).from(requests).where(and(eq(requests.tenantId, tid), eq(requests.status, 'PENDING')));
    const [pendingOnb] = await db.select({ c: sql<number>`count(*)::int` }).from(employeeRegistrationRequests).where(and(eq(employeeRegistrationRequests.tenantId, tid), eq(employeeRegistrationRequests.status, 'PENDING_ADMIN_APPROVAL')));
    const [flaggedCount] = await db.select({ c: sql<number>`count(*)::int` }).from(attendanceEvents).where(and(eq(attendanceEvents.tenantId, tid), eq(attendanceEvents.status, 'FLAGGED_REVIEW')));
    const [acceptedPunches] = await db.select({ c: sql<number>`count(*)::int` }).from(attendanceEvents).where(and(eq(attendanceEvents.tenantId, tid), eq(attendanceEvents.status, 'ACCEPTED')));
    const [openAlerts] = await db.select({ c: sql<number>`count(*)::int` }).from(alerts).where(and(eq(alerts.tenantId, tid), eq(alerts.isResolved, false)));
    const [devCount] = await db.select({ c: sql<number>`count(*)::int` }).from(biometricDevices).where(eq(biometricDevices.tenantId, tid));
    const [latestPayroll] = await db
      .select()
      .from(payrollRuns)
      .where(eq(payrollRuns.tenantId, tid))
      .orderBy(desc(payrollRuns.periodMonth))
      .limit(1);

    const waCreds = await resolveWhatsAppCredentials(tid);

    res.json({
      tenant: req.tenant,
      countryPolicy,
      whatsappConfigured: waCreds.configured,
      kpis: {
        employees: empCount?.c ?? 0,
        pendingRequests: pendingReq?.c ?? 0,
        pendingOnboarding: pendingOnb?.c ?? 0,
        flaggedPunches: flaggedCount?.c ?? 0,
        acceptedPunches: acceptedPunches?.c ?? 0,
        openAlerts: openAlerts?.c ?? 0,
        biometricDevices: devCount?.c ?? 0,
        latestPayrollNetMinor: latestPayroll?.totalNetMinor ?? 0,
        latestPayrollMonth: latestPayroll?.periodMonth ?? null,
      },
    });
  } catch (err) {
    console.error('Dashboard load failed:', err);
    res.status(500).json({ error: 'Failed to load dashboard overview.' });
  }
});

// Edit Global Arab Labor Policy Pack — restricted strictly to Platform Super Admin
app.put('/api/v1/countries/:code', requireAuth, requireSuperAdmin, async (req: AuthRequest, res) => {
  const code = String(req.params.code || '').toUpperCase();
  const parsed = z.object({
    standardWeeklyHours: z.number().int().min(20).max(60).optional(),
    ramadanDailyHours: z.number().int().min(4).max(8).optional(),
    annualPersonalExemptionMinor: z.number().int().min(0).optional(),
    taxBrackets: z.array(z.object({
      minAnnualMinor: z.number().min(0),
      maxAnnualMinor: z.number().nullable(),
      ratePercent: z.number().min(0).max(75),
    })).optional(),
    socialInsurance: z.object({
      employeeNationalPercent: z.number().min(0).max(50),
      employerNationalPercent: z.number().min(0).max(50),
      employeeExpatPercent: z.number().min(0).max(50),
      employerExpatPercent: z.number().min(0).max(50),
      monthlyCapMinor: z.number().nullable(),
      monthlyFloorMinor: z.number().min(0),
      authorityName: z.string().min(1).max(120),
    }).optional(),
    leavePolicy: z.object({
      annualDaysBase: z.number().int().min(0).max(90),
      annualDaysAfterTenure: z.number().int().min(0).max(90),
      annualTenureYears: z.number().int().min(1).max(30),
      sickPaidDays: z.number().int().min(0).max(365),
      sickPartialDays: z.number().int().min(0).max(365),
      sickPartialPercent: z.number().min(0).max(100),
      maternityDays: z.number().int().min(0).max(365),
      paternityDays: z.number().int().min(0).max(60),
      hajjDays: z.number().int().min(0).max(60),
      bereavementDays: z.number().int().min(0).max(30),
      marriageDays: z.number().int().min(0).max(30),
      carryOverCapDays: z.number().int().min(0).max(120),
    }).optional(),
  }).safeParse(req.body);

  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid country policy update' });
    return;
  }
  try {
    const [updated] = await db
      .update(countryPolicies)
      .set({
        ...parsed.data,
        verificationStatus: 'verified',
        updatedAt: new Date(),
      })
      .where(eq(countryPolicies.countryCode, code))
      .returning();
    if (!updated) {
      res.status(404).json({ error: 'Country not found' });
      return;
    }
    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'COUNTRY_POLICY_UPDATED',
      entityType: 'country_policy',
      entityId: code,
    });
    res.json({ country: updated });
  } catch (err) {
    console.error('Policy update failed:', err);
    res.status(500).json({ error: 'Failed to update country policy.' });
  }
});

// --- Branches, Departments, Shifts ---
app.get('/api/v1/org', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const tid = req.tenantId!;
    const [b, d, s] = await Promise.all([
      db.select().from(branches).where(eq(branches.tenantId, tid)),
      db.select().from(departments).where(eq(departments.tenantId, tid)),
      db.select().from(shifts).where(eq(shifts.tenantId, tid)),
    ]);
    res.json({
      branches: b.map(({ qrSecretEnc: _omit, ...rest }) => rest),
      departments: d,
      shifts: s,
    });
  } catch (err) {
    console.error('Org load failed:', err);
    res.status(500).json({ error: 'Failed to load organization structure.' });
  }
});

app.post('/api/v1/branches', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    name: z.string().min(2).max(120),
    address: z.string().max(200).optional(),
    latitude: z.number().min(-90).max(90),
    longitude: z.number().min(-180).max(180),
    geofenceRadiusMeters: z.number().int().min(20).max(5000).default(150),
    requireSelfie: z.boolean().default(false),
    requireQr: z.boolean().default(false),
    allowedIps: z.array(z.string()).optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid branch data' });
    return;
  }
  try {
    const [created] = await db
      .insert(branches)
      .values({
        tenantId: req.tenantId!,
        name: parsed.data.name,
        address: parsed.data.address || '',
        latitude: parsed.data.latitude,
        longitude: parsed.data.longitude,
        geofenceRadiusMeters: parsed.data.geofenceRadiusMeters,
        requireSelfie: parsed.data.requireSelfie,
        requireQr: parsed.data.requireQr,
        allowedIps: parsed.data.allowedIps ?? [],
        qrSecretEnc: encryptSecret(generateApiToken()),
      })
      .returning();
    const { qrSecretEnc: _omit, ...safe } = created;
    res.status(201).json({ branch: safe });
  } catch (err) {
    console.error('Create branch failed:', err);
    res.status(500).json({ error: 'Failed to create branch.' });
  }
});

app.post('/api/v1/departments', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    name: z.string().min(2).max(100),
    branchId: z.number().int().positive().nullable().optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid department data' });
    return;
  }
  const [created] = await db
    .insert(departments)
    .values({ tenantId: req.tenantId!, name: parsed.data.name, branchId: parsed.data.branchId ?? null })
    .returning();
  res.status(201).json({ department: created });
});

app.put('/api/v1/branches/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    name: z.string().min(2).max(120),
    latitude: z.number().min(-90).max(90),
    longitude: z.number().min(-180).max(180),
    geofenceRadiusMeters: z.number().int().min(20).max(5000),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid branch update' });
    return;
  }
  const [updated] = await db
    .update(branches)
    .set(parsed.data)
    .where(and(eq(branches.id, id), eq(branches.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  const { qrSecretEnc: _omit, ...safe } = updated;
  res.json({ branch: safe });
});

app.delete('/api/v1/branches/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [deleted] = await db
    .delete(branches)
    .where(and(eq(branches.id, id), eq(branches.tenantId, req.tenantId!)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Branch not found.' });
    return;
  }
  res.json({ ok: true });
});

app.put('/api/v1/departments/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    name: z.string().min(2).max(100),
    branchId: z.number().int().positive().nullable().optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid department update' });
    return;
  }
  const [updated] = await db
    .update(departments)
    .set({ name: parsed.data.name, branchId: parsed.data.branchId ?? null })
    .where(and(eq(departments.id, id), eq(departments.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Department not found.' });
    return;
  }
  res.json({ department: updated });
});

app.delete('/api/v1/departments/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [deleted] = await db
    .delete(departments)
    .where(and(eq(departments.id, id), eq(departments.tenantId, req.tenantId!)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Department not found.' });
    return;
  }
  res.json({ ok: true });
});

// --- Shifts & Extended Shifts CRUD ---
const shiftSchema = z.object({
  name: z.string().min(2).max(120),
  shiftType: z.enum(['STANDARD', 'EXTENDED', 'OVERNIGHT', 'SPLIT']).default('STANDARD'),
  startTime: z.string().regex(/^\d{2}:\d{2}$/),
  endTime: z.string().regex(/^\d{2}:\d{2}$/),
  extendedSpanDays: z.number().int().min(0).max(2).default(0),
  secondStartTime: z.string().regex(/^\d{2}:\d{2}$/).or(z.literal('')).default(''),
  secondEndTime: z.string().regex(/^\d{2}:\d{2}$/).or(z.literal('')).default(''),
  ramadanStartTime: z.string().regex(/^\d{2}:\d{2}$/).default('10:00'),
  ramadanEndTime: z.string().regex(/^\d{2}:\d{2}$/).default('15:00'),
  workingDays: z.array(z.number().int().min(0).max(6)).min(1).max(7).default([0, 1, 2, 3, 4]),
  graceMinutes: z.number().int().min(0).max(120).default(15),
  earlyLeaveGraceMinutes: z.number().int().min(0).max(120).default(15),
  breakMinutes: z.number().int().min(0).max(360).default(60),
  overtimeAfterMinutes: z.number().int().min(60).max(2880).default(480),
  maxAutoCheckoutHours: z.number().int().min(4).max(72).default(16),
  isNightShift: z.boolean().default(false),
  isActive: z.boolean().default(true),
});

app.get('/api/v1/shifts', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const rows = await db
      .select()
      .from(shifts)
      .where(eq(shifts.tenantId, req.tenantId!))
      .orderBy(shifts.id);
    res.json({ shifts: rows });
  } catch (err) {
    console.error('Load shifts failed:', err);
    res.status(500).json({ error: 'Failed to load shifts.' });
  }
});

app.post('/api/v1/shifts', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = shiftSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid shift configuration', details: parsed.error.flatten() });
    return;
  }
  try {
    const d = parsed.data;
    const sortedDays = Array.from(new Set(d.workingDays)).sort((a, b) => a - b);
    const derivedNight = d.isNightShift || d.shiftType === 'OVERNIGHT' || d.extendedSpanDays > 0 || d.endTime < d.startTime;
    const derivedSpan = d.extendedSpanDays > 0 ? d.extendedSpanDays : (d.shiftType === 'OVERNIGHT' || (d.shiftType !== 'SPLIT' && d.endTime < d.startTime) ? 1 : 0);
    const [created] = await db
      .insert(shifts)
      .values({
        tenantId: req.tenantId!,
        name: d.name.trim(),
        shiftType: d.shiftType,
        startTime: d.startTime,
        endTime: d.endTime,
        extendedSpanDays: derivedSpan,
        secondStartTime: d.shiftType === 'SPLIT' ? d.secondStartTime : '',
        secondEndTime: d.shiftType === 'SPLIT' ? d.secondEndTime : '',
        ramadanStartTime: d.ramadanStartTime,
        ramadanEndTime: d.ramadanEndTime,
        workingDays: sortedDays,
        graceMinutes: d.graceMinutes,
        earlyLeaveGraceMinutes: d.earlyLeaveGraceMinutes,
        breakMinutes: d.breakMinutes,
        overtimeAfterMinutes: d.overtimeAfterMinutes,
        maxAutoCheckoutHours: d.maxAutoCheckoutHours,
        isNightShift: derivedNight,
        isActive: d.isActive,
      })
      .returning();
    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'SHIFT_CREATED',
      entityType: 'shift',
      entityId: created.id,
      afterJson: { name: created.name, shiftType: created.shiftType, workingDays: created.workingDays },
    });
    res.status(201).json({ shift: created });
  } catch (err) {
    console.error('Create shift failed:', err);
    res.status(500).json({ error: 'Failed to create shift.' });
  }
});

app.put('/api/v1/shifts/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = shiftSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid shift configuration', details: parsed.error.flatten() });
    return;
  }
  try {
    const d = parsed.data;
    const sortedDays = Array.from(new Set(d.workingDays)).sort((a, b) => a - b);
    const derivedNight = d.isNightShift || d.shiftType === 'OVERNIGHT' || d.extendedSpanDays > 0 || d.endTime < d.startTime;
    const derivedSpan = d.extendedSpanDays > 0 ? d.extendedSpanDays : (d.shiftType === 'OVERNIGHT' || (d.shiftType !== 'SPLIT' && d.endTime < d.startTime) ? 1 : 0);
    const [updated] = await db
      .update(shifts)
      .set({
        name: d.name.trim(),
        shiftType: d.shiftType,
        startTime: d.startTime,
        endTime: d.endTime,
        extendedSpanDays: derivedSpan,
        secondStartTime: d.shiftType === 'SPLIT' ? d.secondStartTime : '',
        secondEndTime: d.shiftType === 'SPLIT' ? d.secondEndTime : '',
        ramadanStartTime: d.ramadanStartTime,
        ramadanEndTime: d.ramadanEndTime,
        workingDays: sortedDays,
        graceMinutes: d.graceMinutes,
        earlyLeaveGraceMinutes: d.earlyLeaveGraceMinutes,
        breakMinutes: d.breakMinutes,
        overtimeAfterMinutes: d.overtimeAfterMinutes,
        maxAutoCheckoutHours: d.maxAutoCheckoutHours,
        isNightShift: derivedNight,
        isActive: d.isActive,
      })
      .where(and(eq(shifts.id, id), eq(shifts.tenantId, req.tenantId!)))
      .returning();
    if (!updated) {
      res.status(404).json({ error: 'Shift not found.' });
      return;
    }
    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'SHIFT_UPDATED',
      entityType: 'shift',
      entityId: updated.id,
      afterJson: { name: updated.name, shiftType: updated.shiftType, workingDays: updated.workingDays },
    });
    res.json({ shift: updated });
  } catch (err) {
    console.error('Update shift failed:', err);
    res.status(500).json({ error: 'Failed to update shift.' });
  }
});

app.delete('/api/v1/shifts/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  try {
    const [deleted] = await db
      .delete(shifts)
      .where(and(eq(shifts.id, id), eq(shifts.tenantId, req.tenantId!)))
      .returning();
    if (!deleted) {
      res.status(404).json({ error: 'Shift not found.' });
      return;
    }
    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'SHIFT_DELETED',
      entityType: 'shift',
      entityId: id,
    });
    res.json({ ok: true });
  } catch (err) {
    console.error('Delete shift failed:', err);
    res.status(500).json({ error: 'Failed to delete shift.' });
  }
});

// --- Employees CRUD ---
app.get('/api/v1/employees', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        emp: employees,
        branchName: branches.name,
        deptName: departments.name,
        shiftName: shifts.name,
      })
      .from(employees)
      .leftJoin(branches, eq(employees.branchId, branches.id))
      .leftJoin(departments, eq(employees.departmentId, departments.id))
      .leftJoin(shifts, eq(employees.shiftId, shifts.id))
      .where(eq(employees.tenantId, req.tenantId!))
      .orderBy(desc(employees.id));

    res.json({
      employees: rows.map((r) => {
        const { portalPinHash, nationalIdHash: _nih, ...safeEmp } = r.emp;
        return {
          ...safeEmp,
          nationalId: decryptPii(safeEmp.nationalId),
          bankIban: decryptPii(safeEmp.bankIban),
          passportNumber: decryptPii(safeEmp.passportNumber),
          hasPortalPin: Boolean(portalPinHash),
          branchName: r.branchName || '—',
          deptName: r.deptName || '—',
          shiftName: r.shiftName || '—',
        };
      }),
    });
  } catch (err) {
    console.error('Load employees failed:', err);
    res.status(500).json({ error: 'Failed to load employees.' });
  }
});

app.post('/api/v1/employees', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    employeeCode: z.string().min(2).max(40),
    fullName: z.string().min(2).max(120),
    email: z.string().email().optional().or(z.literal('')),
    phoneE164: z.string().max(25).optional(),
    jobTitle: z.string().max(100).optional(),
    branchId: z.number().int().positive().nullable().optional(),
    departmentId: z.number().int().positive().nullable().optional(),
    shiftId: z.number().int().positive().nullable().optional(),
    isExpat: z.boolean().default(false),
    idExpiryDate: z.string().optional(),
    contractEndDate: z.string().optional(),
    basicSalaryMajor: z.number().min(0),
    housingAllowanceMajor: z.number().min(0).default(0),
    transportAllowanceMajor: z.number().min(0).default(0),
    biometricPin: z.string().max(30).optional(),
    portalPin: z.string().regex(/^\d{4,8}$/).or(z.literal('')).optional(),
    bankIban: z.string().max(40).optional(),
    nationalId: z.string().max(40).optional(),
    contractStartDate: z.string().optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid employee data', details: parsed.error.flatten() });
    return;
  }
  try {
    const quota = await checkEmployeeQuota(
      req.tenantId!,
      req.subscription?.maxEmployees ?? req.tenant!.maxEmployees,
      1,
      Boolean(req.dbUser?.isSuperAdmin)
    );
    if (!quota.allowed) {
      res.status(402).json({
        error: `وصلت إلى الحد الأقصى لعدد الموظفين في باقتك الحالية (${quota.current}/${quota.max}). يرجى ترقية الاشتراك من إدارة المنصة.`,
        code: 'EMPLOYEE_LIMIT_REACHED',
      });
      return;
    }
    const dec = req.tenant!.currencyDecimals;
    const [created] = await db
      .insert(employees)
      .values({
        tenantId: req.tenantId!,
        employeeCode: parsed.data.employeeCode.trim(),
        fullName: parsed.data.fullName.trim(),
        email: parsed.data.email || '',
        phoneE164: parsed.data.phoneE164 || '',
        jobTitle: parsed.data.jobTitle || '',
        branchId: parsed.data.branchId ?? null,
        departmentId: parsed.data.departmentId ?? null,
        shiftId: parsed.data.shiftId ?? null,
        nationalityCode: parsed.data.isExpat ? 'EX' : req.tenant!.countryCode,
        isExpat: parsed.data.isExpat,
        idExpiryDate: parsed.data.idExpiryDate || null,
        contractEndDate: parsed.data.contractEndDate || null,
        basicSalaryMinor: majorToMinor(parsed.data.basicSalaryMajor, dec),
        housingAllowanceMinor: majorToMinor(parsed.data.housingAllowanceMajor, dec),
        transportAllowanceMinor: majorToMinor(parsed.data.transportAllowanceMajor, dec),
        biometricPin: parsed.data.biometricPin || '',
        portalPinHash: parsed.data.portalPin ? hashPortalPin(parsed.data.portalPin) : null,
        bankIban: encryptPii(parsed.data.bankIban || ''),
        nationalId: encryptPii(parsed.data.nationalId || ''),
        nationalIdHash: parsed.data.nationalId ? hmacBlindIndex(parsed.data.nationalId) : '',
        ...(parsed.data.contractStartDate ? { contractStartDate: parsed.data.contractStartDate } : {}),
      })
      .returning();
    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'EMPLOYEE_CREATED',
      entityType: 'employee',
      entityId: created.id,
      afterJson: { code: created.employeeCode, fullName: created.fullName },
    });
    const { portalPinHash, ...safeCreated } = created;
    res.status(201).json({ employee: { ...safeCreated, hasPortalPin: Boolean(portalPinHash) } });
  } catch (err) {
    console.error('Create employee failed:', err);
    res.status(400).json({ error: 'Employee code already exists or data invalid.' });
  }
});

// Assign or change employee shift
app.patch('/api/v1/employees/:id/shift', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({ shiftId: z.number().int().positive().nullable() }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid shiftId' });
    return;
  }
  const [updated] = await db
    .update(employees)
    .set({ shiftId: parsed.data.shiftId, updatedAt: new Date() })
    .where(and(eq(employees.id, id), eq(employees.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  res.json({ employee: updated });
});

// Edit Employee
app.put('/api/v1/employees/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    fullName: z.string().min(2).max(120),
    phoneE164: z.string().max(25).optional(),
    jobTitle: z.string().max(100).optional(),
    branchId: z.number().int().positive().nullable().optional(),
    departmentId: z.number().int().positive().nullable().optional(),
    shiftId: z.number().int().positive().nullable().optional(),
    status: z.enum(['ACTIVE', 'PROBATION', 'ON_LEAVE', 'SUSPENDED', 'TERMINATED']).optional(),
    isExpat: z.boolean().optional(),
    basicSalaryMajor: z.number().min(0).optional(),
    housingAllowanceMajor: z.number().min(0).optional(),
    transportAllowanceMajor: z.number().min(0).optional(),
    biometricPin: z.string().max(30).optional(),
    portalPin: z.string().regex(/^\d{4,8}$/).or(z.literal('')).optional(),
    idExpiryDate: z.string().optional().nullable(),
    bankIban: z.string().max(40).optional(),
    nationalId: z.string().max(40).optional(),
    contractStartDate: z.string().optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid employee update' });
    return;
  }
  const dec = req.tenant!.currencyDecimals;
  const d = parsed.data;
  const updates: Record<string, unknown> = {
    fullName: d.fullName.trim(),
    updatedAt: new Date(),
  };
  if (d.phoneE164 !== undefined) updates['phoneE164'] = d.phoneE164;
  if (d.jobTitle !== undefined) updates['jobTitle'] = d.jobTitle;
  if (d.branchId !== undefined) updates['branchId'] = d.branchId;
  if (d.departmentId !== undefined) updates['departmentId'] = d.departmentId;
  if (d.shiftId !== undefined) updates['shiftId'] = d.shiftId;
  if (d.status !== undefined) updates['status'] = d.status;
  if (d.isExpat !== undefined) updates['isExpat'] = d.isExpat;
  if (d.basicSalaryMajor !== undefined) updates['basicSalaryMinor'] = majorToMinor(d.basicSalaryMajor, dec);
  if (d.housingAllowanceMajor !== undefined) updates['housingAllowanceMinor'] = majorToMinor(d.housingAllowanceMajor, dec);
  if (d.transportAllowanceMajor !== undefined) updates['transportAllowanceMinor'] = majorToMinor(d.transportAllowanceMajor, dec);
  if (d.biometricPin !== undefined) updates['biometricPin'] = d.biometricPin;
  if (d.portalPin) updates['portalPinHash'] = hashPortalPin(d.portalPin);
  if (d.idExpiryDate !== undefined) updates['idExpiryDate'] = d.idExpiryDate || null;
  if (d.bankIban !== undefined) updates['bankIban'] = encryptPii(d.bankIban);
  if (d.nationalId !== undefined) {
    updates['nationalId'] = encryptPii(d.nationalId);
    updates['nationalIdHash'] = d.nationalId ? hmacBlindIndex(d.nationalId) : '';
  }
  if (d.contractStartDate) updates['contractStartDate'] = d.contractStartDate;

  const [updated] = await db
    .update(employees)
    .set(updates)
    .where(and(eq(employees.id, id), eq(employees.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'EMPLOYEE_UPDATED',
    entityType: 'employee',
    entityId: id,
    afterJson: { fullName: updated.fullName, status: updated.status },
  });
  const { portalPinHash, ...safeUpdated } = updated;
  res.json({ employee: { ...safeUpdated, hasPortalPin: Boolean(portalPinHash) } });
});

// Delete Employee
app.delete('/api/v1/employees/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [deleted] = await db
    .delete(employees)
    .where(and(eq(employees.id, id), eq(employees.tenantId, req.tenantId!)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'EMPLOYEE_DELETED',
    entityType: 'employee',
    entityId: id,
    beforeJson: { code: deleted.employeeCode, fullName: deleted.fullName },
  });
  res.json({ ok: true });
});

// --- Leave Balances CRUD ---
app.get('/api/v1/leave-balances', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        bal: leaveBalances,
        employeeName: employees.fullName,
        employeeCode: employees.employeeCode,
      })
      .from(leaveBalances)
      .innerJoin(employees, eq(leaveBalances.employeeId, employees.id))
      .where(eq(leaveBalances.tenantId, req.tenantId!))
      .orderBy(desc(leaveBalances.year), employees.fullName);
    res.json({
      balances: rows.map((r) => ({
        ...r.bal,
        employeeName: r.employeeName,
        employeeCode: r.employeeCode,
        remainingDays: Math.max(0, r.bal.entitledDays + r.bal.carriedOverDays - r.bal.usedDays - r.bal.pendingDays),
      })),
    });
  } catch (err) {
    console.error('Leave balances fetch failed:', err);
    res.status(500).json({ error: 'Failed to load leave balances.' });
  }
});

app.post('/api/v1/leave-balances', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    employeeId: z.number().int().positive(),
    year: z.number().int().min(2020).max(2050).default(new Date().getFullYear()),
    leaveType: z.enum(['ANNUAL', 'SICK', 'MATERNITY', 'HAJJ', 'EMERGENCY', 'UNPAID']),
    entitledDays: z.number().min(0).max(365),
    usedDays: z.number().min(0).max(365).default(0),
    carriedOverDays: z.number().min(0).max(120).default(0),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid leave balance data' });
    return;
  }
  const d = parsed.data;
  const [emp] = await db
    .select({ id: employees.id })
    .from(employees)
    .where(and(eq(employees.id, d.employeeId), eq(employees.tenantId, req.tenantId!)))
    .limit(1);
  if (!emp) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  const [existing] = await db
    .select()
    .from(leaveBalances)
    .where(and(
      eq(leaveBalances.employeeId, d.employeeId),
      eq(leaveBalances.year, d.year),
      eq(leaveBalances.leaveType, d.leaveType),
      eq(leaveBalances.tenantId, req.tenantId!)
    ))
    .limit(1);

  if (existing) {
    const [updated] = await db
      .update(leaveBalances)
      .set({ entitledDays: d.entitledDays, usedDays: d.usedDays, carriedOverDays: d.carriedOverDays })
      .where(eq(leaveBalances.id, existing.id))
      .returning();
    res.json({ balance: updated });
    return;
  }
  const [created] = await db
    .insert(leaveBalances)
    .values({
      tenantId: req.tenantId!,
      employeeId: d.employeeId,
      year: d.year,
      leaveType: d.leaveType,
      entitledDays: d.entitledDays,
      usedDays: d.usedDays,
      carriedOverDays: d.carriedOverDays,
    })
    .returning();
  res.status(201).json({ balance: created });
});

app.delete('/api/v1/leave-balances/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [deleted] = await db
    .delete(leaveBalances)
    .where(and(eq(leaveBalances.id, id), eq(leaveBalances.tenantId, req.tenantId!)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Balance not found.' });
    return;
  }
  res.json({ ok: true });
});

// --- Loans & Installments CRUD ---
app.get('/api/v1/loans', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        loan: loans,
        employeeName: employees.fullName,
        employeeCode: employees.employeeCode,
      })
      .from(loans)
      .innerJoin(employees, eq(loans.employeeId, employees.id))
      .where(eq(loans.tenantId, req.tenantId!))
      .orderBy(desc(loans.id));
    res.json({
      loans: rows.map((r) => ({
        ...r.loan,
        employeeName: r.employeeName,
        employeeCode: r.employeeCode,
      })),
    });
  } catch (err) {
    console.error('Loans fetch failed:', err);
    res.status(500).json({ error: 'Failed to load loans.' });
  }
});

app.post('/api/v1/loans', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    employeeId: z.number().int().positive(),
    principalMajor: z.number().positive(),
    monthlyInstallmentMajor: z.number().positive(),
    startMonth: z.string().regex(/^\d{4}-\d{2}$/),
    reason: z.string().max(240).optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid loan data' });
    return;
  }
  const d = parsed.data;
  const dec = req.tenant!.currencyDecimals;
  const [emp] = await db
    .select({ id: employees.id })
    .from(employees)
    .where(and(eq(employees.id, d.employeeId), eq(employees.tenantId, req.tenantId!)))
    .limit(1);
  if (!emp) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  const principalMinor = majorToMinor(d.principalMajor, dec);
  const installmentMinor = Math.min(principalMinor, majorToMinor(d.monthlyInstallmentMajor, dec));
  const [created] = await db
    .insert(loans)
    .values({
      tenantId: req.tenantId!,
      employeeId: d.employeeId,
      principalMinor,
      monthlyInstallmentMinor: installmentMinor,
      remainingMinor: principalMinor,
      startMonth: d.startMonth,
      reason: d.reason || '',
      status: 'ACTIVE',
    })
    .returning();
  res.status(201).json({ loan: created });
});

app.patch('/api/v1/loans/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    status: z.enum(['ACTIVE', 'PAID', 'CANCELLED']).optional(),
    remainingMajor: z.number().min(0).optional(),
    monthlyInstallmentMajor: z.number().positive().optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid loan update' });
    return;
  }
  const dec = req.tenant!.currencyDecimals;
  const updates: Record<string, unknown> = {};
  if (parsed.data.status) updates['status'] = parsed.data.status;
  if (parsed.data.remainingMajor !== undefined) {
    updates['remainingMinor'] = majorToMinor(parsed.data.remainingMajor, dec);
    if (parsed.data.remainingMajor === 0) updates['status'] = 'PAID';
  }
  if (parsed.data.monthlyInstallmentMajor !== undefined) {
    updates['monthlyInstallmentMinor'] = majorToMinor(parsed.data.monthlyInstallmentMajor, dec);
  }
  const [updated] = await db
    .update(loans)
    .set(updates)
    .where(and(eq(loans.id, id), eq(loans.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Loan not found.' });
    return;
  }
  res.json({ loan: updated });
});

app.delete('/api/v1/loans/:id', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [deleted] = await db
    .delete(loans)
    .where(and(eq(loans.id, id), eq(loans.tenantId, req.tenantId!)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Loan not found.' });
    return;
  }
  res.json({ ok: true });
});

// Reset bound mobile device & IP address for an employee and revoke active portal sessions
app.post('/api/v1/employees/:id/reset-device', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [updated] = await db
    .update(employees)
    .set({
      boundDeviceHash: null,
      boundDeviceLabel: null,
      boundDeviceAt: null,
      boundIpAddress: null,
      boundIpAt: null,
      updatedAt: new Date(),
    })
    .where(and(eq(employees.id, id), eq(employees.tenantId, req.tenantId!)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Employee not found.' });
    return;
  }
  await db
    .update(employeePortalSessions)
    .set({ revokedAt: new Date() })
    .where(and(eq(employeePortalSessions.tenantId, req.tenantId!), eq(employeePortalSessions.employeeId, id)));
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'EMPLOYEE_DEVICE_IP_RESET',
    entityType: 'employee',
    entityId: updated.id,
  });
  const { portalPinHash, ...safeUpdated } = updated;
  res.json({ ok: true, employee: { ...safeUpdated, hasPortalPin: Boolean(portalPinHash) } });
});

// --- Onboarding Approval Queue (WhatsApp Phone Verified First-Time Registrations) ---
app.get('/api/v1/onboarding', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(employeeRegistrationRequests)
    .where(eq(employeeRegistrationRequests.tenantId, req.tenantId!))
    .orderBy(desc(employeeRegistrationRequests.createdAt));
  res.json({
    registrations: rows.map(({ otpHash: _omit, ...rest }) => rest),
  });
});

app.post('/api/v1/onboarding/:id/action', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    decision: z.enum(['APPROVE', 'REJECT']),
    rejectionReason: z.string().max(300).optional(),
    employeeCode: z.string().max(40).optional(),
    basicSalaryMajor: z.number().min(0).optional(),
    biometricPin: z.string().max(30).optional(),
    adminNote: z.string().max(300).optional(),
  }).safeParse(req.body);
  if (!parsed.success || !Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid onboarding decision.' });
    return;
  }
  try {
    const [reg] = await db
      .select()
      .from(employeeRegistrationRequests)
      .where(and(eq(employeeRegistrationRequests.id, id), eq(employeeRegistrationRequests.tenantId, req.tenantId!)))
      .limit(1);
    if (!reg) {
      res.status(404).json({ error: 'Registration not found.' });
      return;
    }

    if (parsed.data.decision === 'REJECT') {
      const reason = parsed.data.rejectionReason?.trim() || 'لم تستوفِ البيانات متطلبات التسجيل.';
      await db
        .update(employeeRegistrationRequests)
        .set({
          status: 'REJECTED',
          rejectionReason: reason,
          adminNote: parsed.data.adminNote || '',
          reviewedByUserId: req.dbUser!.id,
          reviewedAt: new Date(),
        })
        .where(eq(employeeRegistrationRequests.id, reg.id));

      const wa = await sendWhatsAppTemplateMessage({
        tenantId: req.tenantId!,
        recipientPhone: reg.phoneE164,
        templateName: 'employee_registration_rejected',
        language: 'ar',
        bodyParams: [reg.fullName, reason],
        relatedEntityType: 'onboarding',
        relatedEntityId: String(reg.id),
      });

      res.json({ ok: true, status: 'REJECTED', whatsappStatus: wa.status });
      return;
    }

    const quota = await checkEmployeeQuota(
      req.tenantId!,
      req.subscription?.maxEmployees ?? req.tenant!.maxEmployees,
      1,
      Boolean(req.dbUser?.isSuperAdmin)
    );
    if (!quota.allowed) {
      res.status(402).json({
        error: `لا يمكن اعتماد الموظف: وصلت للحد الأقصى في باقتك الحالية (${quota.current}/${quota.max}).`,
        code: 'EMPLOYEE_LIMIT_REACHED',
      });
      return;
    }
    const code = parsed.data.employeeCode?.trim() || `EMP-${Date.now().toString().slice(-5)}`;
    const dec = req.tenant!.currencyDecimals;
    const [newEmp] = await db
      .insert(employees)
      .values({
        tenantId: req.tenantId!,
        branchId: reg.requestedBranchId,
        departmentId: reg.requestedDepartmentId,
        employeeCode: code,
        fullName: reg.fullName,
        email: reg.email,
        phoneE164: reg.phoneE164,
        nationalId: encryptPii(decryptPii(reg.nationalId)),
        nationalIdHash: decryptPii(reg.nationalId) ? hmacBlindIndex(decryptPii(reg.nationalId)) : '',
        idType: reg.idType,
        jobTitle: reg.jobTitleRequested,
        nationalityCode: req.tenant!.countryCode,
        basicSalaryMinor: majorToMinor(parsed.data.basicSalaryMajor ?? 0, dec),
        biometricPin: parsed.data.biometricPin || '',
        status: 'ACTIVE',
      })
      .returning();

    await db
      .update(employeeRegistrationRequests)
      .set({
        status: 'APPROVED',
        createdEmployeeId: newEmp.id,
        adminNote: parsed.data.adminNote || '',
        reviewedByUserId: req.dbUser!.id,
        reviewedAt: new Date(),
      })
      .where(eq(employeeRegistrationRequests.id, reg.id));

    const wa = await sendWhatsAppTemplateMessage({
      tenantId: req.tenantId!,
      recipientPhone: reg.phoneE164,
      templateName: 'employee_registration_approved',
      language: 'ar',
      bodyParams: [reg.fullName, req.tenant!.name, code],
      relatedEntityType: 'onboarding',
      relatedEntityId: String(reg.id),
    });

    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'ONBOARDING_APPROVED',
      entityType: 'employee_registration_request',
      entityId: reg.id,
      afterJson: { createdEmployeeId: newEmp.id, code, whatsappStatus: wa.status },
    });

    res.json({ ok: true, status: 'APPROVED', employee: newEmp, whatsappStatus: wa.status });
  } catch (err) {
    console.error('Onboarding action failed:', err);
    res.status(500).json({ error: 'Failed to process onboarding decision.' });
  }
});

// --- Employee Requests & Approvals Workflow (Approve / Reject / Modify & Approve) ---
app.get('/api/v1/requests', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const rows = await db
      .select({
        request: requests,
        employeeName: employees.fullName,
        employeeCode: employees.employeeCode,
        employeePhone: employees.phoneE164,
      })
      .from(requests)
      .leftJoin(employees, eq(requests.employeeId, employees.id))
      .where(eq(requests.tenantId, req.tenantId!))
      .orderBy(desc(requests.createdAt))
      .limit(200);
    res.json({
      requests: rows.map((r) => ({
        ...r.request,
        employeeName: r.employeeName || '—',
        employeeCode: r.employeeCode || '—',
        employeePhone: r.employeePhone || '',
      })),
    });
  } catch (err) {
    console.error('Load requests failed:', err);
    res.status(500).json({ error: 'Failed to load requests.' });
  }
});

app.post('/api/v1/requests', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const parsed = z.object({
    employeeId: z.number().int().positive(),
    type: z.enum(['LEAVE', 'PERMISSION', 'OVERTIME', 'MISSED_PUNCH', 'REMOTE_WORK', 'LOAN', 'EXPENSE', 'HR_LETTER', 'SHIFT_SWAP', 'RESIGNATION']),
    subType: z.string().max(40).optional(),
    startDate: z.string().max(20).optional(),
    endDate: z.string().max(20).optional(),
    hours: z.number().min(0).max(500).default(0),
    amountMajor: z.number().min(0).default(0),
    reason: z.string().min(3).max(500),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid request payload' });
    return;
  }
  try {
    const slaHours = req.tenant!.settings?.approvalSlaHours ?? 48;
    const dec = req.tenant!.currencyDecimals;
    const [created] = await db
      .insert(requests)
      .values({
        tenantId: req.tenantId!,
        employeeId: parsed.data.employeeId,
        type: parsed.data.type,
        subType: parsed.data.subType || '',
        status: 'PENDING',
        startDate: parsed.data.startDate || '',
        endDate: parsed.data.endDate || '',
        hours: parsed.data.hours,
        amountMinor: majorToMinor(parsed.data.amountMajor, dec),
        reason: parsed.data.reason.trim(),
        slaDueAt: new Date(Date.now() + slaHours * 3600000),
      })
      .returning();
    res.status(201).json({ request: created });
  } catch (err) {
    console.error('Create request failed:', err);
    res.status(500).json({ error: 'Failed to submit request.' });
  }
});

app.post('/api/v1/requests/:id/action', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'BRANCH_MANAGER', 'DEPARTMENT_MANAGER'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const parsed = z.object({
    decision: z.enum(['APPROVE', 'REJECT', 'MODIFY_APPROVE', 'REQUEST_INFO']),
    adminNote: z.string().max(400).optional(),
    rejectionReason: z.string().max(400).optional(),
    modifications: z.object({
      startDate: z.string().optional(),
      endDate: z.string().optional(),
      hours: z.number().min(0).optional(),
      amountMajor: z.number().min(0).optional(),
    }).optional(),
  }).safeParse(req.body);
  if (!parsed.success || !Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid request decision.' });
    return;
  }
  try {
    const [existing] = await db
      .select()
      .from(requests)
      .where(and(eq(requests.id, id), eq(requests.tenantId, req.tenantId!)))
      .limit(1);
    if (!existing) {
      res.status(404).json({ error: 'Request not found.' });
      return;
    }

    const [emp] = await db.select().from(employees).where(eq(employees.id, existing.employeeId)).limit(1);
    const dec = req.tenant!.currencyDecimals;
    let newStatus = 'APPROVED';
    const updates: Record<string, unknown> = {
      adminActionByUserId: req.dbUser!.id,
      adminActionAt: new Date(),
      adminNote: parsed.data.adminNote || '',
      updatedAt: new Date(),
    };

    let diffSummary = '';
    if (parsed.data.decision === 'REJECT') {
      if (!parsed.data.rejectionReason?.trim()) {
        res.status(400).json({ error: 'Rejection reason is required.' });
        return;
      }
      newStatus = 'REJECTED';
      updates['rejectionReason'] = parsed.data.rejectionReason.trim();
      diffSummary = parsed.data.rejectionReason.trim();
    } else if (parsed.data.decision === 'REQUEST_INFO') {
      newStatus = 'INFO_REQUESTED';
      diffSummary = parsed.data.adminNote || 'يرجى استكمال التفاصيل.';
    } else if (parsed.data.decision === 'MODIFY_APPROVE' && parsed.data.modifications) {
      newStatus = 'MODIFIED_APPROVED';
      const origSnap = {
        startDate: existing.startDate,
        endDate: existing.endDate,
        hours: existing.hours,
        amountMinor: existing.amountMinor,
      };
      const diff: Record<string, { before: unknown; after: unknown }> = {};
      const mod = parsed.data.modifications;
      if (mod.startDate !== undefined && mod.startDate !== existing.startDate) {
        diff['startDate'] = { before: existing.startDate, after: mod.startDate };
        updates['startDate'] = mod.startDate;
      }
      if (mod.endDate !== undefined && mod.endDate !== existing.endDate) {
        diff['endDate'] = { before: existing.endDate, after: mod.endDate };
        updates['endDate'] = mod.endDate;
      }
      if (mod.hours !== undefined && mod.hours !== existing.hours) {
        diff['hours'] = { before: existing.hours, after: mod.hours };
        updates['hours'] = mod.hours;
      }
      if (mod.amountMajor !== undefined) {
        const newMinor = majorToMinor(mod.amountMajor, dec);
        if (newMinor !== existing.amountMinor) {
          diff['amountMinor'] = { before: existing.amountMinor, after: newMinor };
          updates['amountMinor'] = newMinor;
        }
      }
      updates['originalSnapshotJson'] = origSnap;
      updates['modificationDiffJson'] = diff;
      diffSummary = Object.keys(diff).map((k) => `${k}: ${diff[k].before} → ${diff[k].after}`).join(' | ') || 'تم التعديل والاعتماد';
    }

    updates['status'] = newStatus;
    const [updated] = await db.update(requests).set(updates).where(eq(requests.id, existing.id)).returning();

    let waStatus = 'SKIPPED';
    if (emp?.phoneE164 && emp.whatsappOptIn) {
      const waRes = await sendWhatsAppTemplateMessage({
        tenantId: req.tenantId!,
        recipientPhone: emp.phoneE164,
        templateName: `employee_request_${newStatus.toLowerCase()}`,
        language: 'ar',
        bodyParams: [emp.fullName, existing.type, newStatus, diffSummary || parsed.data.adminNote || '—'],
        relatedEntityType: 'request',
        relatedEntityId: String(existing.id),
      });
      waStatus = waRes.status;
      await db.update(requests).set({ whatsappNotifiedAt: new Date() }).where(eq(requests.id, existing.id));
    }

    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: `REQUEST_${newStatus}`,
      entityType: 'request',
      entityId: existing.id,
      beforeJson: { status: existing.status },
      afterJson: { status: newStatus, whatsappStatus: waStatus },
      reason: diffSummary || parsed.data.adminNote || '',
    });

    res.json({ request: updated, whatsappStatus: waStatus });
  } catch (err) {
    console.error('Request action failed:', err);
    res.status(500).json({ error: 'Failed to process request decision.' });
  }
});

// --- Payroll Engine ---
app.get('/api/v1/payroll', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  try {
    const runs = await db
      .select()
      .from(payrollRuns)
      .where(eq(payrollRuns.tenantId, req.tenantId!))
      .orderBy(desc(payrollRuns.periodMonth));

    const periodParam = typeof req.query.periodMonth === 'string' && /^\d{4}-\d{2}$/.test(req.query.periodMonth)
      ? req.query.periodMonth
      : '';
    const runIdParam = typeof req.query.runId === 'string' ? Number(req.query.runId) : 0;

    const selectedRun =
      (runIdParam > 0 ? runs.find((r) => r.id === runIdParam) : undefined) ||
      (periodParam ? runs.find((r) => r.periodMonth === periodParam) : undefined) ||
      runs[0];

    const items = selectedRun
      ? await db
          .select({
            item: payrollItems,
            employeeName: employees.fullName,
            employeeCode: employees.employeeCode,
            isExpat: employees.isExpat,
          })
          .from(payrollItems)
          .leftJoin(employees, eq(payrollItems.employeeId, employees.id))
          .where(eq(payrollItems.payrollRunId, selectedRun.id))
      : [];
    res.json({
      runs,
      selectedRunId: selectedRun?.id ?? null,
      selectedPeriodMonth: selectedRun?.periodMonth ?? null,
      items: items.map((i) => ({
        ...i.item,
        employeeName: i.employeeName || '—',
        employeeCode: i.employeeCode || '—',
        isExpat: Boolean(i.isExpat),
      })),
    });
  } catch (err) {
    console.error('Payroll load failed:', err);
    res.status(500).json({ error: 'Failed to load payroll runs.' });
  }
});

// Manual bonus/deduction adjustment on an unlocked payroll item (atomic run total recalculation)
app.patch('/api/v1/payroll/items/:itemId/adjust', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER'), async (req: AuthRequest, res) => {
  const itemId = Number(req.params.itemId);
  if (!Number.isInteger(itemId) || itemId <= 0) {
    res.status(400).json({ error: 'معرّف بند الراتب غير صالح.' });
    return;
  }
  const parsed = z.object({
    bonusMajorDelta: z.number().finite().min(-1000000).max(1000000).optional(),
    deductionMajorDelta: z.number().finite().min(-1000000).max(1000000).optional(),
    reason: z.string().trim().min(2).max(240),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'بيانات التعديل غير صالحة (يجب ذكر السبب).' });
    return;
  }
  const bonusDeltaInput = parsed.data.bonusMajorDelta ?? 0;
  const dedDeltaInput = parsed.data.deductionMajorDelta ?? 0;
  if (bonusDeltaInput === 0 && dedDeltaInput === 0) {
    res.status(400).json({ error: 'أدخل قيمة مكافأة أو خصم مختلفة عن الصفر.' });
    return;
  }

  try {
    const result = await db.transaction(async (tx) => {
      const [row] = await tx
        .select({ item: payrollItems, run: payrollRuns })
        .from(payrollItems)
        .innerJoin(payrollRuns, eq(payrollItems.payrollRunId, payrollRuns.id))
        .where(and(eq(payrollItems.id, itemId), eq(payrollItems.tenantId, req.tenantId!)))
        .limit(1);

      if (!row) {
        return { errorStatus: 404, errorMsg: 'بند الراتب غير موجود.' } as const;
      }
      if (row.run.status === 'LOCKED') {
        return { errorStatus: 409, errorMsg: 'لا يمكن تعديل مسير رواتب مقفل نهائيًا.' } as const;
      }

      const dec = row.run.currencyDecimals;
      const bonusDeltaMinor = majorToMinor(bonusDeltaInput, dec);
      const dedDeltaMinor = majorToMinor(dedDeltaInput, dec);

      const newBonusMinor = Math.max(0, row.item.bonusMinor + bonusDeltaMinor);
      const newAbsDedMinor = Math.max(0, row.item.absenceDeductionMinor + dedDeltaMinor);
      const actualBonusDelta = newBonusMinor - row.item.bonusMinor;
      const actualDedDelta = newAbsDedMinor - row.item.absenceDeductionMinor;

      const newGrossMinor = Math.max(0, row.item.grossMinor + actualBonusDelta);
      const newNetMinor = Math.max(
        0,
        newGrossMinor -
          row.item.taxMinor -
          row.item.socialEmployeeMinor -
          row.item.loanDeductionMinor -
          newAbsDedMinor
      );

      const prevBreakdown = (row.item.breakdownJson || {}) as Record<string, unknown>;
      const prevAdj = Array.isArray(prevBreakdown.manualAdjustments)
        ? (prevBreakdown.manualAdjustments as Array<Record<string, unknown>>)
        : [];
      const newBreakdown = {
        ...prevBreakdown,
        manualAdjustments: [
          ...prevAdj,
          {
            at: new Date().toISOString(),
            by: req.dbUser!.email,
            bonusDeltaMinor: actualBonusDelta,
            deductionDeltaMinor: actualDedDelta,
            reason: parsed.data.reason,
          },
        ],
      };

      const [updatedItem] = await tx
        .update(payrollItems)
        .set({
          bonusMinor: newBonusMinor,
          absenceDeductionMinor: newAbsDedMinor,
          grossMinor: newGrossMinor,
          netMinor: newNetMinor,
          breakdownJson: newBreakdown,
        })
        .where(eq(payrollItems.id, row.item.id))
        .returning();

      const allRunItems = await tx
        .select()
        .from(payrollItems)
        .where(eq(payrollItems.payrollRunId, row.run.id));

      const totalGrossMinor = allRunItems.reduce((s, x) => s + x.grossMinor, 0);
      const totalNetMinor = allRunItems.reduce((s, x) => s + x.netMinor, 0);

      const [updatedRun] = await tx
        .update(payrollRuns)
        .set({ totalGrossMinor, totalNetMinor })
        .where(eq(payrollRuns.id, row.run.id))
        .returning();

      return {
        item: updatedItem,
        run: updatedRun,
        before: { bonusMinor: row.item.bonusMinor, absenceDeductionMinor: row.item.absenceDeductionMinor, netMinor: row.item.netMinor },
        after: { bonusMinor: updatedItem.bonusMinor, absenceDeductionMinor: updatedItem.absenceDeductionMinor, netMinor: updatedItem.netMinor },
      } as const;
    });

    if ('errorStatus' in result && result.errorStatus !== undefined) {
      res.status(result.errorStatus).json({ error: result.errorMsg });
      return;
    }

    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'PAYROLL_ITEM_ADJUSTED',
      entityType: 'payroll_item',
      entityId: itemId,
      reason: parsed.data.reason,
      beforeJson: result.before,
      afterJson: result.after,
    });

    res.json({ ok: true, item: result.item, run: result.run });
  } catch (err) {
    console.error('Payroll item adjust failed:', err);
    res.status(500).json({ error: 'تعذّر تعديل بند الراتب.' });
  }
});

app.post('/api/v1/payroll/calculate', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    periodMonth: z.string().regex(/^\d{4}-\d{2}$/),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'periodMonth must be YYYY-MM.' });
    return;
  }
  try {
    const tenant = req.tenant!;
    const [policy] = await db
      .select()
      .from(countryPolicies)
      .where(eq(countryPolicies.countryCode, tenant.countryCode))
      .limit(1);
    if (!policy) {
      res.status(400).json({ error: 'Country policy not found.' });
      return;
    }

    const [existingRun] = await db
      .select()
      .from(payrollRuns)
      .where(and(eq(payrollRuns.tenantId, tenant.id), eq(payrollRuns.periodMonth, parsed.data.periodMonth)))
      .limit(1);
    if (existingRun?.status === 'LOCKED') {
      res.status(409).json({ error: 'Payroll period is already locked and cannot be recalculated.' });
      return;
    }

    // Safely merge tenant-level policy overrides over statutory country policy
    const rawOverrides = (tenant.policyOverrides && typeof tenant.policyOverrides === 'object') ? tenant.policyOverrides : {};
    const effectivePolicy = {
      ...policy,
      standardWeeklyHours:
        typeof rawOverrides['standardWeeklyHours'] === 'number'
          ? (rawOverrides['standardWeeklyHours'] as number)
          : policy.standardWeeklyHours,
      taxAppliesToExpats:
        typeof rawOverrides['taxAppliesToExpats'] === 'boolean'
          ? (rawOverrides['taxAppliesToExpats'] as boolean)
          : policy.taxAppliesToExpats,
      socialInsurance: {
        ...policy.socialInsurance,
        ...(rawOverrides['socialInsurance'] && typeof rawOverrides['socialInsurance'] === 'object'
          ? (rawOverrides['socialInsurance'] as Record<string, unknown>)
          : {}),
      },
      overtimePolicy: {
        ...policy.overtimePolicy,
        ...(rawOverrides['overtimePolicy'] && typeof rawOverrides['overtimePolicy'] === 'object'
          ? (rawOverrides['overtimePolicy'] as Record<string, unknown>)
          : {}),
      },
      eosFormula: {
        ...policy.eosFormula,
        ...(rawOverrides['eosFormula'] && typeof rawOverrides['eosFormula'] === 'object'
          ? (rawOverrides['eosFormula'] as Record<string, unknown>)
          : {}),
      },
    };

    const empList = await db
      .select()
      .from(employees)
      .where(and(eq(employees.tenantId, tenant.id), eq(employees.status, 'ACTIVE')));
    const approvedRequests = await db
      .select()
      .from(requests)
      .where(and(eq(requests.tenantId, tenant.id), eq(requests.status, 'APPROVED')));
    const activeLoans = await db
      .select()
      .from(loans)
      .where(and(eq(loans.tenantId, tenant.id), eq(loans.status, 'ACTIVE')))
      .orderBy(asc(loans.startMonth), asc(loans.id));

    const [yearStr, monthStr] = parsed.data.periodMonth.split('-');
    const periodYear = Number(yearStr);
    const periodMon = Number(monthStr); // 1-12
    const daysInMonth = new Date(Date.UTC(periodYear, periodMon, 0)).getUTCDate();
    const periodStartStr = `${parsed.data.periodMonth}-01`;
    const periodEndStr = `${parsed.data.periodMonth}-${String(daysInMonth).padStart(2, '0')}`;
    const periodStart = new Date(Date.UTC(periodYear, periodMon - 1, 1, 0, 0, 0));
    const periodEnd = new Date(Date.UTC(periodYear, periodMon, 1, 0, 0, 0));
    const tenantTz = tenant.timezone || 'Asia/Riyadh';

    const overlapDaysInMonth = (startStr: string, endStr: string): number => {
      if (!startStr) return 0;
      const effStart = startStr > periodStartStr ? startStr : periodStartStr;
      const effEndRaw = endStr || startStr;
      const effEnd = effEndRaw < periodEndStr ? effEndRaw : periodEndStr;
      if (effEnd < effStart) return 0;
      const sMs = Date.parse(`${effStart}T00:00:00Z`);
      const eMs = Date.parse(`${effEnd}T00:00:00Z`);
      if (!Number.isFinite(sMs) || !Number.isFinite(eMs)) return 0;
      return Math.max(1, Math.round((eMs - sMs) / 86400000) + 1);
    };

    const allShifts = await db.select().from(shifts).where(eq(shifts.tenantId, tenant.id));
    const shiftById = new Map(allShifts.map((s) => [s.id, s]));
    const periodEvents = await db
      .select()
      .from(attendanceEvents)
      .where(and(
        eq(attendanceEvents.tenantId, tenant.id),
        eq(attendanceEvents.status, 'ACCEPTED'),
        gte(attendanceEvents.punchTimeServerUtc, periodStart),
        lt(attendanceEvents.punchTimeServerUtc, periodEnd)
      ))
      .orderBy(asc(attendanceEvents.punchTimeServerUtc));

    const toMinutesHHMM = (t: string) => {
      const [hh, mm] = (t || '09:00').split(':').map(Number);
      return (Number.isFinite(hh) ? hh : 9) * 60 + (Number.isFinite(mm) ? mm : 0);
    };
    const ramadanActive = Boolean(tenant.settings?.ramadanActive);
    const nowYear = periodYear;

    // Atomic transaction guarantees payroll run + items can never be left half-written
    const updatedRun = await db.transaction(async (tx) => {
      let run = existingRun;
      if (!run) {
        [run] = await tx
          .insert(payrollRuns)
          .values({
            tenantId: tenant.id,
            periodMonth: parsed.data.periodMonth,
            currencyCode: tenant.currencyCode,
            currencyDecimals: tenant.currencyDecimals,
            status: 'CALCULATED',
            policySnapshotJson: {
              countryCode: policy.countryCode,
              legalSourceRef: policy.legalSourceRef,
              socialAuthority: effectivePolicy.socialInsurance.authorityName,
              timezone: tenantTz,
              ramadanActive,
            },
            createdByUserId: req.dbUser!.id,
          })
          .returning();
      } else {
        await tx.delete(payrollItems).where(eq(payrollItems.payrollRunId, run.id));
      }

      let totalGross = 0;
      let totalOt = 0;
      let totalDed = 0;
      let totalTax = 0;
      let totalSiEmp = 0;
      let totalSiEr = 0;
      let totalNet = 0;

      for (const emp of empList) {
        const empShift = emp.shiftId ? shiftById.get(emp.shiftId) : undefined;
        const empEvents = periodEvents.filter((ev) => ev.employeeId === emp.id);
        const maxOpenMs = ((empShift?.maxAutoCheckoutHours ?? 16) || 16) * 3600 * 1000;
        const shiftStartStr = ramadanActive && empShift?.ramadanStartTime ? empShift.ramadanStartTime : (empShift?.startTime || '09:00');
        const scheduledStartMin = toMinutesHHMM(shiftStartStr);
        const graceMin = empShift?.graceMinutes ?? 15;
        const otThresholdMin = empShift?.overtimeAfterMinutes ?? 480;
        const breakMin = empShift?.breakMinutes ?? 0;

        // Pair CHECK_IN -> CHECK_OUT using TENANT TIMEZONE (fixes UTC offset bug!)
        let openCheckIn: Date | null = null;
        let attendanceOtMinutes = 0;
        let lateMinutesTotal = 0;
        let pairedShifts = 0;
        for (const ev of empEvents) {
          const ts = new Date(ev.punchTimeServerUtc);
          if (ev.eventType === 'CHECK_IN') {
            openCheckIn = ts;
            const actualMin = getLocalMinutesInTimezone(ts, tenantTz);
            const late = actualMin - (scheduledStartMin + graceMin);
            if (empShift && late > 0 && late <= 240) {
              lateMinutesTotal += late;
            }
          } else if (ev.eventType === 'CHECK_OUT' && openCheckIn) {
            const diffMs = ts.getTime() - openCheckIn.getTime();
            if (diffMs > 0 && diffMs <= maxOpenMs) {
              const workedMin = Math.max(0, Math.round(diffMs / 60000) - breakMin);
              if (workedMin > otThresholdMin) {
                attendanceOtMinutes += workedMin - otThresholdMin;
              }
              pairedShifts += 1;
            }
            openCheckIn = null;
          }
        }

        // STRICT period filtering: ONLY count approved OVERTIME / EXPENSE / UNPAID LEAVE belonging to THIS periodMonth!
        const empApprovedOt = approvedRequests.filter(
          (r) =>
            r.employeeId === emp.id &&
            r.type === 'OVERTIME' &&
            (r.startDate ? r.startDate.startsWith(parsed.data.periodMonth) : new Date(r.createdAt).toISOString().startsWith(parsed.data.periodMonth))
        );
        const approvedOtDayHours = empApprovedOt
          .filter((r) => !/holiday|eid|weekend|عطلة|إجازة/i.test(r.subType || ''))
          .reduce((sum, r) => sum + (r.hours || 0), 0);
        const approvedOtHolidayHours = empApprovedOt
          .filter((r) => /holiday|eid|weekend|عطلة|إجازة/i.test(r.subType || ''))
          .reduce((sum, r) => sum + (r.hours || 0), 0);
        const totalOtDayHours = Math.round((approvedOtDayHours + attendanceOtMinutes / 60) * 100) / 100;

        const approvedExpenseBonusMinor = approvedRequests
          .filter(
            (r) =>
              r.employeeId === emp.id &&
              r.type === 'EXPENSE' &&
              (r.startDate ? r.startDate.startsWith(parsed.data.periodMonth) : new Date(r.createdAt).toISOString().startsWith(parsed.data.periodMonth))
          )
          .reduce((sum, r) => sum + Math.max(0, r.amountMinor || 0), 0);

        const unpaidLeaveDays = approvedRequests
          .filter((r) => r.employeeId === emp.id && r.type === 'LEAVE' && (r.subType || '').toUpperCase().includes('UNPAID'))
          .reduce((sum, r) => sum + overlapDaysInMonth(r.startDate, r.endDate), 0);

        // Mid-month join/termination proration
        let activeDays = daysInMonth;
        if (emp.contractStartDate && emp.contractStartDate > periodStartStr && emp.contractStartDate <= periodEndStr) {
          const joinDay = Number(emp.contractStartDate.slice(8, 10)) || 1;
          activeDays = Math.max(0, daysInMonth - joinDay + 1);
        }
        if (emp.contractEndDate && emp.contractEndDate >= periodStartStr && emp.contractEndDate < periodEndStr) {
          const endDay = Number(emp.contractEndDate.slice(8, 10)) || daysInMonth;
          activeDays = Math.min(activeDays, Math.max(0, endDay));
        }
        const prorationFactor = Math.min(1, Math.max(0, activeDays / daysInMonth));

        // Only deduct loans whose startMonth <= periodMonth
        const loanDed = activeLoans
          .filter((l) => l.employeeId === emp.id && (!l.startMonth || l.startMonth <= parsed.data.periodMonth))
          .reduce((sum, l) => sum + Math.min(l.monthlyInstallmentMinor, l.remainingMinor), 0);
        const startYear = Number(emp.contractStartDate?.slice(0, 4)) || nowYear;
        const startMon = Number(emp.contractStartDate?.slice(5, 7)) || 1;
        const yearsOfService = Math.max(0.1, (nowYear - startYear) + (periodMon - startMon) / 12);

        const calc = calculateMonthlyPayroll({
          basicSalaryMinor: emp.basicSalaryMinor,
          housingAllowanceMinor: emp.housingAllowanceMinor,
          transportAllowanceMinor: emp.transportAllowanceMinor,
          otherAllowancesMinor: emp.otherAllowancesMinor,
          overtimeHoursDay: totalOtDayHours,
          overtimeHoursHoliday: approvedOtHolidayHours,
          absentDays: 0,
          unpaidLeaveDays,
          lateMinutes: lateMinutesTotal,
          bonusMinor: approvedExpenseBonusMinor,
          loanDeductionMinor: loanDed,
          prorationFactor,
          isExpat: emp.isExpat,
          yearsOfService,
          policy: {
            currencyDecimals: effectivePolicy.currencyDecimals,
            standardWeeklyHours: effectivePolicy.standardWeeklyHours,
            taxBrackets: effectivePolicy.taxBrackets,
            annualPersonalExemptionMinor: effectivePolicy.annualPersonalExemptionMinor,
            taxAppliesToExpats: effectivePolicy.taxAppliesToExpats,
            socialInsurance: effectivePolicy.socialInsurance,
            overtimePolicy: effectivePolicy.overtimePolicy,
            eosFormula: effectivePolicy.eosFormula,
          },
        });

        await tx.insert(payrollItems).values({
          tenantId: tenant.id,
          payrollRunId: run.id,
          employeeId: emp.id,
          basicSalaryMinor: Math.round(emp.basicSalaryMinor * prorationFactor),
          allowancesMinor: calc.allowancesMinor,
          overtimeMinor: calc.overtimeMinor,
          bonusMinor: approvedExpenseBonusMinor,
          absentDays: unpaidLeaveDays,
          lateMinutes: lateMinutesTotal,
          absenceDeductionMinor: calc.absenceDeductionMinor,
          loanDeductionMinor: loanDed,
          taxMinor: calc.taxMinor,
          socialEmployeeMinor: calc.socialEmployeeMinor,
          socialEmployerMinor: calc.socialEmployerMinor,
          grossMinor: calc.grossMinor,
          netMinor: calc.netMinor,
          eosAccrualMinor: calc.eosAccrualMinor,
          breakdownJson: {
            taxBreakdown: calc.taxBreakdown,
            shiftName: empShift?.name || null,
            ramadanActive,
            timezone: tenantTz,
            pairedShifts,
            attendanceOtHours: Math.round((attendanceOtMinutes / 60) * 100) / 100,
            approvedOtHours: approvedOtDayHours + approvedOtHolidayHours,
            approvedExpenseBonusMinor,
            unpaidLeaveDays,
            prorationFactor: Math.round(prorationFactor * 1000) / 1000,
          },
        });

        totalGross += calc.grossMinor;
        totalOt += calc.overtimeMinor;
        totalDed += calc.absenceDeductionMinor + loanDed;
        totalTax += calc.taxMinor;
        totalSiEmp += calc.socialEmployeeMinor;
        totalSiEr += calc.socialEmployerMinor;
        totalNet += calc.netMinor;
      }

      const [saved] = await tx
        .update(payrollRuns)
        .set({
          employeeCount: empList.length,
          totalGrossMinor: totalGross,
          totalOvertimeMinor: totalOt,
          totalDeductionsMinor: totalDed,
          totalTaxMinor: totalTax,
          totalSocialEmployeeMinor: totalSiEmp,
          totalSocialEmployerMinor: totalSiEr,
          totalNetMinor: totalNet,
          status: 'CALCULATED',
        })
        .where(eq(payrollRuns.id, run.id))
        .returning();

      return saved;
    });

    await writeAuditLog({
      tenantId: tenant.id,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'PAYROLL_CALCULATED',
      entityType: 'payroll_run',
      entityId: updatedRun.id,
      afterJson: { periodMonth: parsed.data.periodMonth, employees: empList.length, totalNet: updatedRun.totalNetMinor },
    });

    res.json({ run: updatedRun });
  } catch (err) {
    console.error('Payroll calculation failed:', err);
    res.status(500).json({ error: 'Failed to calculate payroll.' });
  }
});

app.post('/api/v1/payroll/:id/lock', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'PAYROLL_OFFICER'), async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  if (!req.tenant!.policyConfirmedAt) {
    res.status(409).json({
      error: 'يجب مراجعة وتأكيد قوانين العمل والضرائب والتأمينات للدولة في شاشة (قوانين الدول) قبل إقفال مسير الرواتب.',
    });
    return;
  }
  try {
    const result = await db.transaction(async (tx) => {
      const [existing] = await tx
        .select()
        .from(payrollRuns)
        .where(and(eq(payrollRuns.id, id), eq(payrollRuns.tenantId, req.tenantId!)))
        .limit(1);
      if (!existing) return { error: 'NOT_FOUND' as const };
      if (existing.status === 'LOCKED') return { error: 'ALREADY_LOCKED' as const };

      // Automatically decrement active employee loan balances (FIFO, idempotent)
      let loansUpdated = 0;
      if (!existing.loansSettledAt) {
        const items = await tx
          .select()
          .from(payrollItems)
          .where(eq(payrollItems.payrollRunId, existing.id));
        for (const item of items) {
          let remainingToDeduct = item.loanDeductionMinor || 0;
          if (remainingToDeduct <= 0) continue;
          const empLoans = await tx
            .select()
            .from(loans)
            .where(and(eq(loans.tenantId, req.tenantId!), eq(loans.employeeId, item.employeeId), eq(loans.status, 'ACTIVE')))
            .orderBy(asc(loans.startMonth), asc(loans.id));
          for (const ln of empLoans) {
            if (remainingToDeduct <= 0) break;
            const take = Math.min(ln.monthlyInstallmentMinor, ln.remainingMinor, remainingToDeduct);
            if (take <= 0) continue;
            const newRem = Math.max(0, ln.remainingMinor - take);
            await tx
              .update(loans)
              .set({ remainingMinor: newRem, status: newRem === 0 ? 'PAID' : 'ACTIVE' })
              .where(eq(loans.id, ln.id));
            remainingToDeduct -= take;
            loansUpdated += 1;
          }
        }
      }

      const [locked] = await tx
        .update(payrollRuns)
        .set({
          status: 'LOCKED',
          lockedByUserId: req.dbUser!.id,
          lockedAt: new Date(),
          loansSettledAt: existing.loansSettledAt || new Date(),
        })
        .where(eq(payrollRuns.id, existing.id))
        .returning();

      return { locked, loansUpdated };
    });

    if ('error' in result) {
      res.status(result.error === 'NOT_FOUND' ? 404 : 409).json({
        error: result.error === 'NOT_FOUND' ? 'Payroll run not found.' : 'Payroll run is already locked.',
      });
      return;
    }

    await writeAuditLog({
      tenantId: req.tenantId!,
      actorUserId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      actorRole: req.membership!.role,
      action: 'PAYROLL_LOCKED',
      entityType: 'payroll_run',
      entityId: result.locked.id,
      afterJson: { periodMonth: result.locked.periodMonth, loansSettledCount: result.loansUpdated },
    });

    res.json({ run: result.locked, loansSettledCount: result.loansUpdated });
  } catch (err) {
    console.error('Payroll lock failed:', err);
    res.status(500).json({ error: 'Failed to lock payroll run.' });
  }
});

// End-of-Service Final Settlement Calculator (EOSB)
app.post('/api/v1/payroll/eosb-estimate', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const parsed = z.object({
    employeeId: z.number().int().positive(),
    endDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
    reason: z.enum(['TERMINATION', 'RESIGNATION']),
    remainingAnnualLeaveDays: z.number().min(0).max(365).optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid EOSB parameters.' });
    return;
  }
  try {
    const tenant = req.tenant!;
    const [emp] = await db
      .select()
      .from(employees)
      .where(and(eq(employees.id, parsed.data.employeeId), eq(employees.tenantId, tenant.id)))
      .limit(1);
    if (!emp) {
      res.status(404).json({ error: 'Employee not found.' });
      return;
    }
    const [policy] = await db
      .select()
      .from(countryPolicies)
      .where(eq(countryPolicies.countryCode, tenant.countryCode))
      .limit(1);
    if (!policy) {
      res.status(400).json({ error: 'Country policy not found.' });
      return;
    }
    const empLoans = await db
      .select()
      .from(loans)
      .where(and(eq(loans.tenantId, tenant.id), eq(loans.employeeId, emp.id), eq(loans.status, 'ACTIVE')));
    const outstandingLoansMinor = empLoans.reduce((s, l) => s + (l.remainingMinor || 0), 0);

    let leaveDays = parsed.data.remainingAnnualLeaveDays;
    if (leaveDays === undefined) {
      const [bal] = await db
        .select()
        .from(leaveBalances)
        .where(and(eq(leaveBalances.tenantId, tenant.id), eq(leaveBalances.employeeId, emp.id), eq(leaveBalances.leaveType, 'ANNUAL')))
        .orderBy(desc(leaveBalances.year))
        .limit(1);
      leaveDays = bal ? Math.max(0, bal.entitledDays + bal.carriedOverDays - bal.usedDays) : 0;
    }

    const startMs = Date.parse(`${emp.contractStartDate || parsed.data.endDate}T00:00:00Z`);
    const endMs = Date.parse(`${parsed.data.endDate}T00:00:00Z`);
    const yearsOfService = Math.max(0, (endMs - startMs) / (365.25 * 86400000));

    const settlement = calculateEndOfServiceSettlement({
      basicSalaryMinor: emp.basicSalaryMinor,
      housingAllowanceMinor: emp.housingAllowanceMinor,
      transportAllowanceMinor: emp.transportAllowanceMinor,
      otherAllowancesMinor: emp.otherAllowancesMinor,
      yearsOfService,
      reason: parsed.data.reason,
      remainingAnnualLeaveDays: leaveDays,
      outstandingLoansMinor,
      eosFormula: policy.eosFormula,
    });

    res.json({
      employee: { id: emp.id, employeeCode: emp.employeeCode, fullName: emp.fullName, contractStartDate: emp.contractStartDate },
      yearsOfService: Math.round(yearsOfService * 100) / 100,
      remainingAnnualLeaveDays: leaveDays,
      currencyCode: tenant.currencyCode,
      currencyDecimals: tenant.currencyDecimals,
      eosFormulaBasis: policy.eosFormula.basis,
      settlement,
    });
  } catch (err) {
    console.error('EOSB estimate failed:', err);
    res.status(500).json({ error: 'Failed to calculate EOSB settlement.' });
  }
});

// --- Smart Alerts, WhatsApp Logs & Audit Logs ---
app.get('/api/v1/alerts', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  await runSmartAlertScan(req.tenantId!).catch(() => undefined);
  const rows = await db
    .select()
    .from(alerts)
    .where(eq(alerts.tenantId, req.tenantId!))
    .orderBy(desc(alerts.createdAt))
    .limit(100);
  res.json({ alerts: rows });
});

app.post('/api/v1/alerts/:id/resolve', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const id = Number(req.params.id);
  const [updated] = await db
    .update(alerts)
    .set({ isResolved: true, isRead: true, resolvedByUserId: req.dbUser!.id, resolvedAt: new Date() })
    .where(and(eq(alerts.id, id), eq(alerts.tenantId, req.tenantId!)))
    .returning();
  res.json({ alert: updated });
});

app.get('/api/v1/whatsapp/logs', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const creds = await resolveWhatsAppCredentials(req.tenantId!);
  const logs = await db
    .select()
    .from(whatsappMessages)
    .where(eq(whatsappMessages.tenantId, req.tenantId!))
    .orderBy(desc(whatsappMessages.createdAt))
    .limit(100);
  res.json({
    configured: creds.configured,
    apiVersion: creds.apiVersion,
    hasAppSecret: Boolean(creds.appSecret),
    hasVerifyToken: Boolean(creds.verifyToken),
    logs,
  });
});

app.post('/api/v1/whatsapp/test', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    phoneE164: z.string().regex(/^\+?[0-9]{8,15}$/),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid phone number (use E.164 format e.g. +9665XXXXXXXX).' });
    return;
  }
  const wa = await sendWhatsAppTemplateMessage({
    tenantId: req.tenantId!,
    recipientPhone: parsed.data.phoneE164.trim(),
    templateName: 'hello_world',
    language: 'en',
    bodyParams: [],
    relatedEntityType: 'test',
    relatedEntityId: String(req.tenantId!),
  });
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'WHATSAPP_TEST_SENT',
    entityType: 'whatsapp_message',
    entityId: wa.messageLogId,
    afterJson: { status: wa.status },
  });
  res.json(wa);
});

app.get('/api/v1/audit-logs', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN', 'AUDITOR'), async (req: AuthRequest, res) => {
  const logs = await db
    .select()
    .from(auditLogs)
    .where(eq(auditLogs.tenantId, req.tenantId!))
    .orderBy(desc(auditLogs.createdAt))
    .limit(150);
  res.json({ logs });
});

// --- RBAC Team Members ---
app.get('/api/v1/team', requireAuth, requireTenant, async (req: AuthRequest, res) => {
  const rows = await db
    .select({
      membershipId: tenantMemberships.id,
      role: tenantMemberships.role,
      scopeType: tenantMemberships.scopeType,
      isActive: tenantMemberships.isActive,
      email: users.email,
      displayName: users.displayName,
    })
    .from(tenantMemberships)
    .innerJoin(users, eq(tenantMemberships.userId, users.id))
    .where(eq(tenantMemberships.tenantId, req.tenantId!));
  res.json({ members: rows });
});

app.post('/api/v1/team/invite', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const parsed = z.object({
    email: z.string().email(),
    displayName: z.string().max(120).optional(),
    role: z.enum(['TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER', 'BRANCH_MANAGER', 'DEPARTMENT_MANAGER', 'AUDITOR', 'EMPLOYEE']),
    scopeType: z.enum(['ALL_TENANT', 'BRANCH', 'DEPARTMENT', 'SELF']).default('ALL_TENANT'),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid team invite data' });
    return;
  }
  const canGrantOwner = Boolean(req.dbUser?.isSuperAdmin) || req.membership!.role === 'TENANT_OWNER';
  if (parsed.data.role === 'TENANT_OWNER' && !canGrantOwner) {
    res.status(403).json({ error: 'فقط مدير الشركة (TENANT_OWNER) يمكنه منح صلاحية مالك الشركة.' });
    return;
  }
  const email = parsed.data.email.trim().toLowerCase();
  let [userRow] = await db.select().from(users).where(eq(users.email, email)).limit(1);
  if (!userRow) {
    [userRow] = await db
      .insert(users)
      .values({
        uid: `pending:${email}`,
        email,
        displayName: parsed.data.displayName?.trim() || email.split('@')[0],
        preferredLang: 'ar',
      })
      .returning();
  }
  const [existing] = await db
    .select()
    .from(tenantMemberships)
    .where(and(eq(tenantMemberships.tenantId, req.tenantId!), eq(tenantMemberships.userId, userRow.id)))
    .limit(1);
  if (existing) {
    if (existing.role === 'TENANT_OWNER' && !canGrantOwner) {
      res.status(403).json({ error: 'لا يمكنك تعديل صلاحيات مالك الشركة.' });
      return;
    }
    const [updated] = await db
      .update(tenantMemberships)
      .set({ role: parsed.data.role, scopeType: parsed.data.scopeType, isActive: true })
      .where(eq(tenantMemberships.id, existing.id))
      .returning();
    res.json({ membership: updated });
    return;
  }

  // Enforce SaaS maxUsers quota for this subscriber tenant
  const userQuota = await checkUserQuota(
    req.tenantId!,
    req.subscription?.maxUsers ?? req.tenant!.maxUsers,
    Boolean(req.dbUser?.isSuperAdmin)
  );
  if (!userQuota.allowed) {
    res.status(402).json({
      error: `وصلت للحد الأقصى لعدد المستخدمين في باقتك الحالية (${userQuota.current}/${userQuota.max}).`,
      code: 'USER_LIMIT_REACHED',
    });
    return;
  }

  const [created] = await db
    .insert(tenantMemberships)
    .values({
      tenantId: req.tenantId!,
      userId: userRow.id,
      role: parsed.data.role,
      scopeType: parsed.data.scopeType,
      isActive: true,
    })
    .returning();
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'TEAM_MEMBER_ADDED',
    entityType: 'membership',
    entityId: created.id,
    afterJson: { email, role: created.role, scopeType: created.scopeType },
  });
  res.status(201).json({ membership: created });
});

app.patch('/api/v1/team/:membershipId', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.membershipId);
  const parsed = z.object({
    role: z.enum(['TENANT_OWNER', 'HR_ADMIN', 'PAYROLL_OFFICER', 'BRANCH_MANAGER', 'DEPARTMENT_MANAGER', 'AUDITOR', 'EMPLOYEE']),
    scopeType: z.enum(['ALL_TENANT', 'BRANCH', 'DEPARTMENT', 'SELF']).optional(),
  }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid role update' });
    return;
  }
  const [target] = await db
    .select()
    .from(tenantMemberships)
    .where(and(eq(tenantMemberships.id, id), eq(tenantMemberships.tenantId, req.tenantId!)))
    .limit(1);
  if (!target) {
    res.status(404).json({ error: 'Member not found.' });
    return;
  }
  const canGrantOwner = Boolean(req.dbUser?.isSuperAdmin) || req.membership!.role === 'TENANT_OWNER';
  if ((target.role === 'TENANT_OWNER' || parsed.data.role === 'TENANT_OWNER') && !canGrantOwner) {
    res.status(403).json({ error: 'فقط مدير الشركة (TENANT_OWNER) يمكنه تعديل صلاحيات المالك.' });
    return;
  }
  const [updated] = await db
    .update(tenantMemberships)
    .set({ role: parsed.data.role, ...(parsed.data.scopeType ? { scopeType: parsed.data.scopeType } : {}) })
    .where(and(eq(tenantMemberships.id, id), eq(tenantMemberships.tenantId, req.tenantId!)))
    .returning();
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'TEAM_ROLE_UPDATED',
    entityType: 'membership',
    entityId: id,
    beforeJson: { role: target.role, scopeType: target.scopeType },
    afterJson: { role: updated.role, scopeType: updated.scopeType },
  });
  res.json({ membership: updated });
});

app.delete('/api/v1/team/:membershipId', requireAuth, requireTenant, requireRole('TENANT_OWNER', 'HR_ADMIN'), async (req: AuthRequest, res) => {
  const id = Number(req.params.membershipId);
  if (id === req.membership!.id && !req.dbUser?.isSuperAdmin) {
    res.status(400).json({ error: 'Cannot remove your own active membership.' });
    return;
  }
  const [target] = await db
    .select()
    .from(tenantMemberships)
    .where(and(eq(tenantMemberships.id, id), eq(tenantMemberships.tenantId, req.tenantId!)))
    .limit(1);
  if (!target) {
    res.status(404).json({ error: 'Member not found.' });
    return;
  }
  const canRemoveOwner = Boolean(req.dbUser?.isSuperAdmin) || req.membership!.role === 'TENANT_OWNER';
  if (target.role === 'TENANT_OWNER' && !canRemoveOwner) {
    res.status(403).json({ error: 'لا يمكنك إزالة مالك الشركة الرئيسي.' });
    return;
  }
  await db
    .delete(tenantMemberships)
    .where(and(eq(tenantMemberships.id, id), eq(tenantMemberships.tenantId, req.tenantId!)));
  await writeAuditLog({
    tenantId: req.tenantId!,
    actorUserId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    actorRole: req.membership!.role,
    action: 'TEAM_MEMBER_REMOVED',
    entityType: 'membership',
    entityId: id,
    beforeJson: { role: target.role },
  });
  res.json({ ok: true });
});

// --- Vite Middleware / Static Production Build ---
async function startServer() {
  try {
    await seedSaasPlans();
  } catch (err) {
    console.error('SaaS plans seed warning:', err);
  }
  const isProd = process.env['NODE_ENV'] === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false,
        watch: null,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir, {
      setHeaders: (res, filePath) => {
        if (
          filePath.endsWith('index.html') ||
          filePath.endsWith('sw.js') ||
          filePath.endsWith('registerSW.js') ||
          filePath.endsWith('manifest.webmanifest')
        ) {
          res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        } else if (filePath.includes(`${path.sep}assets${path.sep}`)) {
          res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        }
      },
    }));
    app.get('*', (req, res) => {
      if (
        req.path.startsWith('/api/') ||
        req.path.startsWith('/iclock/') ||
        req.path.startsWith('/assets/')
      ) {
        res.status(404).json({ error: 'Not found' });
        return;
      }
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env['PORT'] || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`NaWaH (نَواة) HR server running on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Server boot error:', err);
  process.exit(1);
});
