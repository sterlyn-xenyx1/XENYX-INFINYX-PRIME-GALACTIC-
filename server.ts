import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import {
  countAdmins,
  createSessionRow,
  deleteDigitalProduct,
  deletePost,
  deleteProduct,
  deleteSessionRow,
  ensureSeeded,
  findAdminByEmail,
  findAdminById,
  findCustomerByEmail,
  findCustomerById,
  findDigitalFileById,
  findDigitalProductById,
  findOrderById,
  findPostById,
  findProductById,
  findVipTierById,
  getOrCreateUser,
  getSessionRow,
  getSiteConfigs,
  insertAdmin,
  insertAuditLog,
  insertCustomer,
  insertDigitalFile,
  insertDigitalProduct,
  insertGiftSpin,
  insertOrder,
  insertPost,
  insertProduct,
  listAdmins,
  listAuditLogs,
  listCustomers,
  listDigitalFiles,
  listDigitalProducts,
  listGiftSpinsByOwner,
  listOrders,
  listPosts,
  listProducts,
  listVendors,
  listVipTiers,
  revokeSubjectSessionRows,
  saveSiteConfig,
  updateAdmin,
  updateCustomer,
  updateDigitalProduct,
  updateOrderStatus,
  updatePost,
  updateProduct,
  updateVipTier,
} from './src/db/store.ts';
import type {
  StoredAdmin,
  StoredCustomer,
  StoredDigitalFile,
} from './src/db/store.ts';
import { requireAuth } from './src/middleware/auth.ts';
import type { AuthRequest } from './src/middleware/auth.ts';
import type {
  AdminAccountView,
  AuditLogEntry,
  CommunityPost,
  CustomerAccountView,
  DigitalProduct,
  OrderRecord,
  OrderStatus,
  Product,
  SiteContentConfig,
  VipTierId,
} from './src/types.ts';
import {
  hasPermission,
  isValidHexColor,
  isValidSafeUrl,
} from './src/utils/adminRbac.ts';
import type { AdminPermission, AdminRole } from './src/utils/adminRbac.ts';
import {
  calculateCartTotals,
  generateOrderId,
  validateEmail,
} from './src/utils/commerce.ts';
import {
  GIFT_PRIZES,
  SPIN_PRICE_USD,
  SPIN_TICKET_ITEM_ID,
  formatRewardCode,
  pickWeightedPrizeIndex,
} from './src/utils/spinWheel.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(__dirname, 'data');
const UPLOAD_DIR = path.resolve(DATA_DIR, 'uploads');
const DIGITAL_DIR = path.resolve(DATA_DIR, 'digital');

fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(DIGITAL_DIR, { recursive: true });

// Session secret (env or in-memory random fallback — never hardcoded)
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const ADMIN_ACCESS_KEY = (process.env.ADMIN_ACCESS_KEY || '').trim();
const SUPER_ADMIN_EMAIL = (process.env.SUPER_ADMIN_EMAIL || 'wyxlxstore@gmail.com').trim().toLowerCase();
const SUPER_ADMIN_BOOTSTRAP_PASSWORD = (process.env.SUPER_ADMIN_PASSWORD || '').trim();
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

function asyncRoute<Req extends Request = Request>(
  fn: (req: Req, res: Response, next: NextFunction) => Promise<void>,
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    Promise.resolve(fn(req as Req, res, next)).catch((error: unknown) => {
      console.error('API route error:', error);
      if (res.headersSent) {
        next(error);
        return;
      }
      const message =
        error instanceof Error && error.message
          ? error.message
          : 'Erreur interne du serveur.';
      res.status(500).json({ error: message });
    });
  };
}

function hashToken(rawToken: string): string {
  return crypto.createHmac('sha256', SESSION_SECRET).update(rawToken).digest('hex');
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function safeEqualText(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function toAdminView(a: StoredAdmin): AdminAccountView {
  return {
    id: a.id,
    name: a.name,
    email: a.email,
    role: a.role,
    active: a.active,
    createdAt: a.createdAt,
    lastLoginAt: a.lastLoginAt,
  };
}

function toCustomerView(c: StoredCustomer, allOrders: OrderRecord[]): CustomerAccountView {
  const cOrders = allOrders.filter(
    (o) => o.customerId === c.id || o.email.toLowerCase() === c.email.toLowerCase(),
  );
  const totalSpentUsd =
    Math.round(
      cOrders
        .filter((o) => o.orderStatus !== 'Annulée')
        .reduce((sum, o) => sum + o.totalUsd, 0) * 100,
    ) / 100;
  return {
    id: c.id,
    name: c.name,
    email: c.email,
    phone: c.phone,
    country: c.country,
    vipTier: c.vipTier,
    rewardPoints: c.rewardPoints,
    active: c.active,
    memberSince: c.memberSince,
    ordersCount: cOrders.length,
    totalSpentUsd,
  };
}

async function logActivity(
  actor: { id: string; name: string; role: AdminRole },
  action: string,
  target: string,
  details: string,
): Promise<void> {
  const entry: AuditLogEntry = {
    id: `log-${crypto.randomUUID().slice(0, 8)}`,
    at: new Date().toISOString(),
    actorId: actor.id,
    actorName: actor.name,
    actorRole: actor.role,
    action,
    target,
    details,
  };
  await insertAuditLog(entry);
}

async function issueSession(kind: 'admin' | 'customer', subjectId: string): Promise<string> {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  await createSessionRow({
    tokenHash,
    kind,
    subjectId,
    expiresAt: Date.now() + SESSION_TTL_MS,
  });
  return rawToken;
}

function getBearerToken(req: Request): string | null {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return token || null;
}

interface AdminRequest extends Request {
  admin?: StoredAdmin;
  sessionHash?: string;
}

interface CustomerRequest extends Request {
  customer?: StoredCustomer;
  sessionHash?: string;
}

function requireAdmin(permission?: AdminPermission): RequestHandler {
  return asyncRoute<AdminRequest>(async (req, res, next) => {
    const rawToken = getBearerToken(req);
    if (!rawToken) {
      res.status(401).json({ error: 'Authentification administrateur requise.' });
      return;
    }
    const tokenHash = hashToken(rawToken);
    const session = await getSessionRow(tokenHash);
    if (!session || session.kind !== 'admin' || session.expiresAt < Date.now()) {
      if (session) await deleteSessionRow(tokenHash);
      res.status(401).json({ error: 'Session expirée ou invalide.' });
      return;
    }
    const admin = await findAdminById(session.subjectId);
    if (!admin || !admin.active) {
      await deleteSessionRow(tokenHash);
      res.status(403).json({ error: 'Compte administrateur désactivé ou introuvable.' });
      return;
    }
    if (permission && !hasPermission(admin.role, permission)) {
      res.status(403).json({ error: 'Permissions insuffisantes pour cette action.' });
      return;
    }
    req.admin = admin;
    req.sessionHash = tokenHash;
    next();
  });
}

async function optionalCustomer(req: CustomerRequest): Promise<StoredCustomer | null> {
  const rawToken = getBearerToken(req);
  if (!rawToken) return null;
  const session = await getSessionRow(hashToken(rawToken));
  if (!session || session.kind !== 'customer' || session.expiresAt < Date.now()) return null;
  const customer = await findCustomerById(session.subjectId);
  return customer && customer.active ? customer : null;
}

function detectImageExtension(buf: Buffer): { ext: string; mime: string } | null {
  if (buf.length < 12) return null;
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return { ext: 'png', mime: 'image/png' };
  }
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  if (
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  return null;
}

function sanitizeSiteConfig(
  incoming: Partial<SiteContentConfig>,
  current: SiteContentConfig,
): SiteContentConfig {
  const nextTheme = {
    obsidian:
      incoming.theme?.obsidian && isValidHexColor(incoming.theme.obsidian)
        ? incoming.theme.obsidian
        : current.theme.obsidian,
    violet:
      incoming.theme?.violet && isValidHexColor(incoming.theme.violet)
        ? incoming.theme.violet
        : current.theme.violet,
    blue:
      incoming.theme?.blue && isValidHexColor(incoming.theme.blue)
        ? incoming.theme.blue
        : current.theme.blue,
    gold:
      incoming.theme?.gold && isValidHexColor(incoming.theme.gold)
        ? incoming.theme.gold
        : current.theme.gold,
  };

  const str = (val: unknown, fallback: string, maxLen = 600): string =>
    typeof val === 'string' ? val.trim().slice(0, maxLen) : fallback;

  const url = (val: unknown, fallback: string): string => {
    if (typeof val !== 'string') return fallback;
    const trimmed = val.trim();
    if (!trimmed) return '';
    return isValidSafeUrl(trimmed) ? trimmed : fallback;
  };

  const allowedBuiltins = ['hero', 'about', 'featured', 'mission', 'posters', 'ecosystem', 'cta'];
  const sectionOrder = Array.isArray(incoming.sectionOrder)
    ? incoming.sectionOrder.filter((id) => allowedBuiltins.includes(id))
    : [...current.sectionOrder];
  for (const id of allowedBuiltins) {
    if (!sectionOrder.includes(id as SiteContentConfig['sectionOrder'][number])) {
      sectionOrder.push(id as SiteContentConfig['sectionOrder'][number]);
    }
  }

  const hiddenSections = Array.isArray(incoming.hiddenSections)
    ? incoming.hiddenSections.filter((id) => allowedBuiltins.includes(id) && id !== 'hero')
    : current.hiddenSections;

  const customSections = Array.isArray(incoming.customSections)
    ? incoming.customSections.slice(0, 12).map((s) => ({
        id: str(s.id, `sec-${crypto.randomUUID().slice(0, 6)}`, 40),
        kicker: str(s.kicker, 'Section', 60),
        title: str(s.title, 'Nouvelle section', 120),
        body: str(s.body, '', 600),
        buttonLabel: str(s.buttonLabel, 'Découvrir', 50),
        buttonTarget: (
          ['home', 'shop', 'premium', 'platform', 'community', 'digital', 'gifts', 'account', 'contact'].includes(
            s.buttonTarget,
          )
            ? s.buttonTarget
            : 'shop'
        ) as SiteContentConfig['customSections'][number]['buttonTarget'],
        image: s.image && isValidSafeUrl(s.image) ? s.image.trim() : undefined,
        visible: Boolean(s.visible),
      }))
    : current.customSections;

  return {
    ...current,
    siteName: str(incoming.siteName, current.siteName, 80) || current.siteName,
    logoText: str(incoming.logoText, current.logoText, 80) || current.logoText,
    logoUrl: url(incoming.logoUrl, current.logoUrl),
    sloganMain: str(incoming.sloganMain, current.sloganMain, 140),
    heroBadge: str(incoming.heroBadge, current.heroBadge, 80),
    heroLine1: str(incoming.heroLine1, current.heroLine1, 80),
    heroLine2: str(incoming.heroLine2, current.heroLine2, 80),
    heroSubtitle: str(incoming.heroSubtitle, current.heroSubtitle, 400),
    heroRotatingSlogan: str(incoming.heroRotatingSlogan, current.heroRotatingSlogan, 160),
    heroPrimaryCta: str(incoming.heroPrimaryCta, current.heroPrimaryCta, 50),
    heroSecondaryCta: str(incoming.heroSecondaryCta, current.heroSecondaryCta, 50),
    heroBgImage: url(incoming.heroBgImage, current.heroBgImage) || current.heroBgImage,
    aboutKicker: str(incoming.aboutKicker, current.aboutKicker, 60),
    aboutTitle: str(incoming.aboutTitle, current.aboutTitle, 100),
    aboutAccent: str(incoming.aboutAccent, current.aboutAccent, 100),
    aboutSubtitle: str(incoming.aboutSubtitle, current.aboutSubtitle, 260),
    aboutCardTitle: str(incoming.aboutCardTitle, current.aboutCardTitle, 100),
    aboutBody1: str(incoming.aboutBody1, current.aboutBody1, 600),
    aboutBody2: str(incoming.aboutBody2, current.aboutBody2, 600),
    featuredKicker: str(incoming.featuredKicker, current.featuredKicker, 60),
    featuredTitle: str(incoming.featuredTitle, current.featuredTitle, 100),
    featuredAccent: str(incoming.featuredAccent, current.featuredAccent, 100),
    featuredSubtitle: str(incoming.featuredSubtitle, current.featuredSubtitle, 260),
    missionKicker: str(incoming.missionKicker, current.missionKicker, 60),
    missionTitle: str(incoming.missionTitle, current.missionTitle, 120),
    missionAccent: str(incoming.missionAccent, current.missionAccent, 120),
    missionBody: str(incoming.missionBody, current.missionBody, 400),
    missionCta: str(incoming.missionCta, current.missionCta, 50),
    missionBgImage: url(incoming.missionBgImage, current.missionBgImage) || current.missionBgImage,
    postersKicker: str(incoming.postersKicker, current.postersKicker, 60),
    postersTitle: str(incoming.postersTitle, current.postersTitle, 100),
    postersAccent: str(incoming.postersAccent, current.postersAccent, 100),
    postersSubtitle: str(incoming.postersSubtitle, current.postersSubtitle, 260),
    ecosystemKicker: str(incoming.ecosystemKicker, current.ecosystemKicker, 60),
    ecosystemTitle: str(incoming.ecosystemTitle, current.ecosystemTitle, 100),
    ecosystemAccent: str(incoming.ecosystemAccent, current.ecosystemAccent, 100),
    ecosystemSubtitle: str(incoming.ecosystemSubtitle, current.ecosystemSubtitle, 260),
    ctaKicker: str(incoming.ctaKicker, current.ctaKicker, 60),
    ctaTitle: str(incoming.ctaTitle, current.ctaTitle, 100),
    ctaAccent: str(incoming.ctaAccent, current.ctaAccent, 100),
    ctaBody: str(incoming.ctaBody, current.ctaBody, 280),
    ctaPrimary: str(incoming.ctaPrimary, current.ctaPrimary, 50),
    ctaSecondary: str(incoming.ctaSecondary, current.ctaSecondary, 50),
    theme: nextTheme,
    sectionOrder: sectionOrder as SiteContentConfig['sectionOrder'],
    hiddenSections: hiddenSections as SiteContentConfig['hiddenSections'],
    customSections,
    enabledLanguages:
      Array.isArray(incoming.enabledLanguages) && incoming.enabledLanguages.length > 0
        ? incoming.enabledLanguages
        : current.enabledLanguages,
    enabledCurrencies:
      Array.isArray(incoming.enabledCurrencies) && incoming.enabledCurrencies.length > 0
        ? incoming.enabledCurrencies
        : current.enabledCurrencies,
    paymentsNote: str(incoming.paymentsNote, current.paymentsNote, 360),
    maintenanceMode:
      typeof incoming.maintenanceMode === 'boolean'
        ? incoming.maintenanceMode
        : current.maintenanceMode,
    maintenanceMessage: str(incoming.maintenanceMessage, current.maintenanceMessage, 320),
    updatedAt: new Date().toISOString(),
  };
}

function hasUnpublishedSiteChanges(
  draft: SiteContentConfig,
  published: SiteContentConfig,
): boolean {
  const { updatedAt: _u1, publishedVersion: _v1, maintenanceMode: _m1, maintenanceMessage: _mm1, ...draftRest } = draft;
  const { updatedAt: _u2, publishedVersion: _v2, maintenanceMode: _m2, maintenanceMessage: _mm2, ...pubRest } = published;
  return JSON.stringify(draftRest) !== JSON.stringify(pubRest);
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '16mb' }));

// Lazy first-request seeding on /api/* only (never runs on server startup)
app.use(
  '/api',
  asyncRoute(async (_req, _res, next) => {
    await ensureSeeded({
      superAdminEmail: SUPER_ADMIN_EMAIL,
      superAdminBootstrapPassword: SUPER_ADMIN_BOOTSTRAP_PASSWORD,
    });
    next();
  }),
);

// Serve uploaded product/site images safely (no path traversal)
app.get('/uploads/:filename', (req: Request, res: Response) => {
  const filename = req.params.filename || '';
  if (!/^[a-f0-9-]{8,64}\.(png|jpg|webp)$/i.test(filename)) {
    res.status(400).json({ error: 'Nom de fichier invalide.' });
    return;
  }
  const resolved = path.resolve(UPLOAD_DIR, filename);
  if (!resolved.startsWith(UPLOAD_DIR + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'Fichier introuvable.' });
    return;
  }
  res.setHeader('Cache-Control', 'public, max-age=604800');
  res.sendFile(resolved);
});

// ======================== FIREBASE AUTH USER SYNC ========================

app.get(
  '/api/auth/me',
  requireAuth,
  asyncRoute<AuthRequest>(async (req, res) => {
    const uid = req.user!.uid;
    const email = req.user!.email ?? '';
    const userRow = await getOrCreateUser(uid, email);
    res.json({ user: userRow });
  }),
);

// ======================== PUBLIC API ========================

app.get(
  '/api/public/site',
  asyncRoute(async (_req, res) => {
    const [{ published }, prods, digs, vends, tiers, allPosts] = await Promise.all([
      getSiteConfigs(),
      listProducts(true),
      listDigitalProducts(true),
      listVendors(),
      listVipTiers(),
      listPosts(),
    ]);
    res.json({
      site: published,
      products: prods,
      digitalProducts: digs,
      vendors: vends,
      vipTiers: tiers,
      posts: allPosts,
    });
  }),
);

app.post(
  '/api/public/auth/register',
  asyncRoute(async (req, res) => {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const country = String(req.body?.country || 'Haïti').trim().slice(0, 60);

    if (name.length < 2) {
      res.status(400).json({ error: 'Le nom complet doit contenir au moins 2 caractères.' });
      return;
    }
    if (!validateEmail(email)) {
      res.status(400).json({ error: 'Adresse e-mail invalide.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Le mot de passe doit contenir au moins 6 caractères.' });
      return;
    }
    if (await findCustomerByEmail(email)) {
      res.status(409).json({ error: 'Un compte client existe déjà avec cette adresse e-mail.' });
      return;
    }

    const customer: StoredCustomer = {
      id: `cust-${crypto.randomUUID().slice(0, 10)}`,
      name: name.slice(0, 80),
      email,
      phone: '',
      country: country || 'Haïti',
      vipTier: 'SILVER',
      rewardPoints: 0,
      active: true,
      passwordHash: hashPassword(password),
      memberSince: new Date().toISOString().slice(0, 10),
      notifications: [
        {
          id: `notif-${Date.now()}`,
          title: 'Bienvenue sur XENYX INFINYX PRIME',
          message: 'Votre compte client sécurisé est désormais enregistré sur notre serveur.',
          createdAt: new Date().toISOString(),
          read: false,
        },
      ],
    };
    await insertCustomer(customer);

    const token = await issueSession('customer', customer.id);
    res.status(201).json({
      token,
      user: {
        id: customer.id,
        name: customer.name,
        email: customer.email,
        phone: customer.phone,
        country: customer.country,
        vipTier: customer.vipTier,
        rewardPoints: customer.rewardPoints,
        memberSince: customer.memberSince,
      },
      notifications: customer.notifications,
    });
  }),
);

app.post(
  '/api/public/auth/login',
  asyncRoute(async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const customer = await findCustomerByEmail(email);
    if (!customer || !verifyPassword(password, customer.passwordHash)) {
      res.status(401).json({ error: 'E-mail ou mot de passe incorrect.' });
      return;
    }
    if (!customer.active) {
      res.status(403).json({ error: 'Ce compte client a été désactivé par l’administration.' });
      return;
    }
    const token = await issueSession('customer', customer.id);
    const allOrders = await listOrders();
    res.json({
      token,
      user: {
        id: customer.id,
        name: customer.name,
        email: customer.email,
        phone: customer.phone,
        country: customer.country,
        vipTier: customer.vipTier,
        rewardPoints: customer.rewardPoints,
        memberSince: customer.memberSince,
      },
      notifications: customer.notifications,
      orders: allOrders.filter(
        (o) =>
          o.customerId === customer.id ||
          o.email.toLowerCase() === customer.email.toLowerCase(),
      ),
    });
  }),
);

app.post(
  '/api/public/orders',
  asyncRoute<CustomerRequest>(async (req, res) => {
    const customer = await optionalCustomer(req);
    const items = Array.isArray(req.body?.items) ? req.body.items : [];
    const email = String(req.body?.email || customer?.email || '').trim().toLowerCase();
    const paymentMethod = String(req.body?.paymentMethod || 'cod');

    if (items.length === 0) {
      res.status(400).json({ error: 'Votre panier est vide.' });
      return;
    }
    if (!validateEmail(email)) {
      res.status(400).json({ error: 'Adresse e-mail de commande invalide.' });
      return;
    }

    const [catalogProducts, catalogDigital] = await Promise.all([
      listProducts(true),
      listDigitalProducts(true),
    ]);

    const verifiedItems = [];
    for (const raw of items) {
      const qty = Math.max(1, Math.min(99, Math.floor(Number(raw.quantity) || 1)));
      if (raw.itemId === SPIN_TICKET_ITEM_ID) {
        verifiedItems.push({
          key: SPIN_TICKET_ITEM_ID,
          itemId: SPIN_TICKET_ITEM_ID,
          type: 'digital' as const,
          name: 'Ticket Spin — Mes cadeaux',
          priceUsd: SPIN_PRICE_USD,
          accent: 'gold' as const,
          quantity: qty,
        });
      } else if (raw.type === 'digital') {
        const dig = catalogDigital.find((d) => d.id === raw.itemId);
        if (!dig) continue;
        verifiedItems.push({
          key: dig.id,
          itemId: dig.id,
          type: 'digital' as const,
          name: dig.title,
          priceUsd: dig.priceUsd,
          image: dig.coverImage,
          accent: dig.accent,
          quantity: qty,
        });
      } else {
        const prod = catalogProducts.find((p) => p.id === raw.itemId);
        if (!prod) continue;
        verifiedItems.push({
          key: String(raw.key || prod.id),
          itemId: prod.id,
          type: 'physical' as const,
          name: prod.name,
          priceUsd: prod.priceUsd,
          image: prod.image,
          size: raw.size ? String(raw.size).slice(0, 20) : undefined,
          color: raw.color ? String(raw.color).slice(0, 30) : undefined,
          quantity: qty,
        });
      }
    }
    if (verifiedItems.length === 0) {
      res.status(400).json({ error: 'Aucun article disponible trouvé dans la commande.' });
      return;
    }

    const vipTier: VipTierId = customer?.vipTier ?? 'SILVER';
    const totals = calculateCartTotals(verifiedItems, vipTier);
    const validMethods = ['moncash', 'natcash', 'cod', 'card', 'paypal'];
    const method = validMethods.includes(paymentMethod) ? paymentMethod : 'cod';

    const order: OrderRecord = {
      id: generateOrderId(),
      createdAt: new Date().toISOString(),
      items: verifiedItems,
      subtotalUsd: totals.subtotalUsd,
      discountUsd: totals.discountUsd,
      shippingUsd: totals.shippingUsd,
      totalUsd: totals.totalUsd,
      currency: req.body?.currency || 'USD',
      paymentMethod: method as OrderRecord['paymentMethod'],
      paymentStatus: method === 'cod' ? 'cod_pending_confirmation' : 'pending_provider',
      orderStatus: 'En attente',
      customerId: customer?.id,
      customerName: customer?.name || req.body?.address?.fullName || email.split('@')[0],
      address: req.body?.address,
      email,
      notes: req.body?.notes ? String(req.body.notes).slice(0, 400) : undefined,
    };

    await insertOrder(order);
    if (customer) {
      const nextNotifications = [
        {
          id: `notif-ord-${Date.now()}`,
          title: `Commande ${order.id} enregistrée`,
          message: 'Votre commande a été enregistrée et sera vérifiée par notre équipe.',
          createdAt: new Date().toISOString(),
          read: false,
        },
        ...(Array.isArray(customer.notifications) ? customer.notifications : []),
      ];
      await updateCustomer(customer.id, {
        rewardPoints: customer.rewardPoints + totals.rewardPointsEarned,
        notifications: nextNotifications,
      });
    }
    res.status(201).json({ order });
  }),
);

// Community public posting/comments/reports synced to PostgreSQL
app.post(
  '/api/public/posts',
  asyncRoute<CustomerRequest>(async (req, res) => {
    const customer = await optionalCustomer(req);
    const title = String(req.body?.title || '').trim().slice(0, 120);
    const body = String(req.body?.body || '').trim().slice(0, 1200);
    const topic = ['Style', 'Idées', 'Expériences', 'Nouveautés'].includes(req.body?.topic)
      ? req.body.topic
      : 'Style';
    if (title.length < 3 || body.length < 6) {
      res.status(400).json({ error: 'Titre et message requis.' });
      return;
    }
    const post: CommunityPost = {
      id: `post-${crypto.randomUUID().slice(0, 8)}`,
      author: customer?.name || 'Membre Invité',
      tier: customer?.vipTier || 'SILVER',
      topic,
      title,
      body,
      createdAt: new Date().toISOString(),
      likes: 0,
      reports: 0,
      comments: [],
    };
    await insertPost(post);
    res.status(201).json({ post });
  }),
);

// ======================== MES CADEAUX (SPIN $5.99) ========================

function resolveSpinOwnerKey(customer: StoredCustomer | null, rawVisitorId: unknown): string | null {
  if (customer) return `cust:${customer.id}`;
  const vid = typeof rawVisitorId === 'string' ? rawVisitorId.trim() : '';
  if (/^[a-zA-Z0-9_-]{8,64}$/.test(vid)) return `vis:${vid}`;
  return null;
}

app.get(
  '/api/public/spins',
  asyncRoute<CustomerRequest>(async (req, res) => {
    const customer = await optionalCustomer(req);
    const ownerKey = resolveSpinOwnerKey(customer, req.query.visitorId);
    if (!ownerKey) {
      res.json({ spins: [] });
      return;
    }
    const spins = await listGiftSpinsByOwner(ownerKey, 50);
    res.json({
      spins: spins.map(({ ownerKey: _owner, customerId: _cid, email: _email, ...publicSpin }) => publicSpin),
    });
  }),
);

app.post(
  '/api/public/spins',
  asyncRoute<CustomerRequest>(async (req, res) => {
    const customer = await optionalCustomer(req);
    const ownerKey = resolveSpinOwnerKey(customer, req.body?.visitorId);
    if (!ownerKey) {
      res.status(400).json({ error: 'Identifiant visiteur requis pour enregistrer le cadeau.' });
      return;
    }
    const unit = crypto.randomInt(0, 1_000_000) / 1_000_000;
    const prizeIndex = pickWeightedPrizeIndex(unit, GIFT_PRIZES);
    const prize = GIFT_PRIZES[prizeIndex];
    const rewardCode = formatRewardCode(crypto.randomBytes(4).toString('hex'));

    const saved = await insertGiftSpin({
      id: `spin-${crypto.randomUUID().slice(0, 10)}`,
      ownerKey,
      customerId: customer?.id ?? null,
      email: customer?.email ?? null,
      priceUsd: SPIN_PRICE_USD,
      prizeId: prize.id,
      prizeLabel: prize.label,
      prizeKind: prize.kind,
      prizeValue: prize.valueLabel,
      rewardCode,
      paymentStatus: 'pending_provider',
      redeemed: false,
      createdAt: new Date().toISOString(),
    });

    const { ownerKey: _owner, customerId: _cid, email: _email, ...publicSpin } = saved;
    res.status(201).json({
      spin: publicSpin,
      prizeIndex,
    });
  }),
);

app.post(
  '/api/public/posts/:id/report',
  asyncRoute(async (req, res) => {
    const post = await findPostById(req.params.id);
    if (!post) {
      res.status(404).json({ error: 'Publication introuvable.' });
      return;
    }
    const nextReports = post.reports + 1;
    await updatePost(post.id, { reports: nextReports });
    res.json({ ok: true, reports: nextReports });
  }),
);

app.post(
  '/api/public/posts/:id/comment',
  asyncRoute<CustomerRequest>(async (req, res) => {
    const customer = await optionalCustomer(req);
    const post = await findPostById(req.params.id);
    const content = String(req.body?.content || '').trim().slice(0, 600);
    if (!post) {
      res.status(404).json({ error: 'Publication introuvable.' });
      return;
    }
    if (!content) {
      res.status(400).json({ error: 'Commentaire vide.' });
      return;
    }
    const comment = {
      id: `c-${crypto.randomUUID().slice(0, 8)}`,
      author: customer?.name || 'Membre Invité',
      content,
      createdAt: new Date().toISOString(),
    };
    const nextComments = [...(Array.isArray(post.comments) ? post.comments : []), comment];
    await updatePost(post.id, { comments: nextComments });
    res.status(201).json({ comment });
  }),
);

// Secure digital file download (admin OR customer with confirmed/delivered order)
app.get(
  '/api/digital/download/:digitalProductId',
  asyncRoute(async (req, res) => {
    const item = await findDigitalProductById(req.params.digitalProductId);
    if (!item || !item.fileId) {
      res.status(404).json({ error: 'Aucun fichier numérique attaché à ce produit.' });
      return;
    }
    const fileMeta = await findDigitalFileById(item.fileId);
    if (!fileMeta) {
      res.status(404).json({ error: 'Fichier introuvable sur le serveur.' });
      return;
    }

    const rawToken = getBearerToken(req);
    if (!rawToken) {
      res.status(401).json({ error: 'Authentification requise pour télécharger ce fichier.' });
      return;
    }
    const session = await getSessionRow(hashToken(rawToken));
    if (!session || session.expiresAt < Date.now()) {
      res.status(401).json({ error: 'Session invalide.' });
      return;
    }

    let allowed = false;
    if (session.kind === 'admin') {
      const admin = await findAdminById(session.subjectId);
      allowed = Boolean(
        admin &&
          admin.active &&
          (hasPermission(admin.role, 'digital:manage') || hasPermission(admin.role, 'orders:view')),
      );
    } else {
      const customer = await findCustomerById(session.subjectId);
      if (customer && customer.active) {
        const allOrders = await listOrders();
        allowed = allOrders.some(
          (o) =>
            (o.customerId === customer.id ||
              o.email.toLowerCase() === customer.email.toLowerCase()) &&
            (o.paymentStatus === 'confirmed' || o.orderStatus === 'Livrée') &&
            o.items.some((it) => it.itemId === item.id),
        );
      }
    }
    if (!allowed) {
      res.status(403).json({ error: 'Accès refusé : paiement confirmé requis.' });
      return;
    }

    const resolved = path.resolve(DIGITAL_DIR, fileMeta.storedName);
    if (!resolved.startsWith(DIGITAL_DIR + path.sep) || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Fichier absent sur le disque.' });
      return;
    }
    res.download(resolved, fileMeta.originalName);
  }),
);

// ======================== ADMIN AUTH ========================

app.get(
  '/api/admin/auth/status',
  asyncRoute(async (_req, res) => {
    const adminCount = await countAdmins();
    res.json({
      needsSetup: adminCount === 0,
      requiresAccessKey: Boolean(ADMIN_ACCESS_KEY),
      superAdminEmail: SUPER_ADMIN_EMAIL,
    });
  }),
);

app.post(
  '/api/admin/auth/setup',
  asyncRoute(async (req, res) => {
    if ((await countAdmins()) > 0) {
      res.status(409).json({ error: 'Le compte Super administrateur est déjà configuré.' });
      return;
    }
    if (ADMIN_ACCESS_KEY) {
      const providedKey = String(req.body?.accessKey || '').trim();
      if (!safeEqualText(providedKey, ADMIN_ACCESS_KEY)) {
        res.status(403).json({ error: 'Clé d’accès serveur invalide.' });
        return;
      }
    }
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (name.length < 2) {
      res.status(400).json({ error: 'Veuillez saisir un nom d’au moins 2 caractères.' });
      return;
    }
    if (!validateEmail(email)) {
      res.status(400).json({ error: 'Veuillez saisir une adresse e-mail valide.' });
      return;
    }
    if (email !== SUPER_ADMIN_EMAIL) {
      res.status(403).json({
        error: `La configuration initiale est réservée au compte officiel ${SUPER_ADMIN_EMAIL}.`,
      });
      return;
    }
    if (password.length < 8) {
      res.status(400).json({ error: 'Le mot de passe doit contenir au moins 8 caractères.' });
      return;
    }

    const admin: StoredAdmin = {
      id: `adm-${crypto.randomUUID().slice(0, 8)}`,
      name: name.slice(0, 80),
      email,
      role: 'SUPER_ADMIN',
      active: true,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
      lastLoginAt: new Date().toISOString(),
    };
    await insertAdmin(admin);
    await logActivity(
      admin,
      'CONFIGURATION INITIALE',
      'Super administrateur',
      `Compte initial créé : ${admin.email}`,
    );

    const token = await issueSession('admin', admin.id);
    res.status(201).json({ token, admin: toAdminView(admin) });
  }),
);

app.post(
  '/api/admin/auth/login',
  asyncRoute(async (req, res) => {
    if (ADMIN_ACCESS_KEY) {
      const providedKey = String(req.body?.accessKey || '').trim();
      if (!safeEqualText(providedKey, ADMIN_ACCESS_KEY)) {
        res.status(403).json({ error: 'Clé d’accès serveur invalide.' });
        return;
      }
    }
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const admin = await findAdminByEmail(email);
    if (!admin || !verifyPassword(password, admin.passwordHash)) {
      res.status(401).json({ error: 'Identifiants administrateur incorrects.' });
      return;
    }
    if (!admin.active) {
      res.status(403).json({ error: 'Ce compte administrateur est désactivé.' });
      return;
    }
    const nowIso = new Date().toISOString();
    await updateAdmin(admin.id, { lastLoginAt: nowIso });
    admin.lastLoginAt = nowIso;
    await logActivity(admin, 'CONNEXION', 'Console Admin', 'Nouvelle session ouverte');

    const token = await issueSession('admin', admin.id);
    res.json({ token, admin: toAdminView(admin) });
  }),
);

app.get('/api/admin/auth/me', requireAdmin(), (req: AdminRequest, res: Response) => {
  res.json({ admin: toAdminView(req.admin!) });
});

app.post(
  '/api/admin/auth/logout',
  requireAdmin(),
  asyncRoute<AdminRequest>(async (req, res) => {
    if (req.sessionHash) await deleteSessionRow(req.sessionHash);
    await logActivity(req.admin!, 'DÉCONNEXION', 'Console Admin', 'Session fermée');
    res.json({ ok: true });
  }),
);

// ======================== ADMIN DASHBOARD & STATS ========================

app.get(
  '/api/admin/stats',
  requireAdmin('overview:view'),
  asyncRoute(async (_req, res) => {
    const [allOrders, allCustomers, allProducts, allDigital, allPosts, logs, siteConfigs] =
      await Promise.all([
        listOrders(),
        listCustomers(),
        listProducts(false),
        listDigitalProducts(false),
        listPosts(),
        listAuditLogs(10),
        getSiteConfigs(),
      ]);

    const revenueStatuses: OrderStatus[] = ['Confirmée', 'En préparation', 'Expédiée', 'Livrée'];
    const revenueOrders = allOrders.filter((o) => revenueStatuses.includes(o.orderStatus));
    const totalSalesUsd =
      Math.round(
        revenueOrders.reduce((sum, o) => sum + (Number.isFinite(o.totalUsd) ? o.totalUsd : 0), 0) *
          100,
      ) / 100;

    const byDate = new Map<string, { amountUsd: number; ordersCount: number }>();
    for (const ord of revenueOrders) {
      const day = ord.createdAt.slice(0, 10);
      const prev = byDate.get(day) || { amountUsd: 0, ordersCount: 0 };
      byDate.set(day, {
        amountUsd: Math.round((prev.amountUsd + ord.totalUsd) * 100) / 100,
        ordersCount: prev.ordersCount + 1,
      });
    }
    const salesSeries = Array.from(byDate.entries())
      .sort((a, b) => a[0].localeCompare(b[0]))
      .slice(-14)
      .map(([date, val]) => ({ date, amountUsd: val.amountUsd, ordersCount: val.ordersCount }));

    res.json({
      totalSalesUsd,
      registeredUsers: allCustomers.length,
      totalOrders: allOrders.length,
      pendingOrders: allOrders.filter((o) => o.orderStatus === 'En attente').length,
      premiumMembers: allCustomers.filter((c) => ['SILVER', 'GOLD', 'INFINITY'].includes(c.vipTier))
        .length,
      publishedProducts: allProducts.filter((p) => p.published !== false).length,
      totalProducts: allProducts.length,
      digitalProductsCount: allDigital.length,
      reportedPostsCount: allPosts.filter((p) => p.reports > 0).length,
      salesSeries,
      recentOrders: allOrders.slice(0, 6),
      recentMembers: allCustomers.slice(0, 6).map((c) => toCustomerView(c, allOrders)),
      recentActivities: logs,
      maintenanceMode: siteConfigs.published.maintenanceMode,
      hasUnpublishedChanges: hasUnpublishedSiteChanges(siteConfigs.draft, siteConfigs.published),
    });
  }),
);

// ======================== FILE UPLOADS ========================

app.post(
  '/api/admin/upload-image',
  requireAdmin(),
  asyncRoute<AdminRequest>(async (req, res) => {
    const canUpload =
      hasPermission(req.admin!.role, 'products:manage') ||
      hasPermission(req.admin!.role, 'site:edit') ||
      hasPermission(req.admin!.role, 'digital:manage');
    if (!canUpload) {
      res.status(403).json({ error: 'Permission refusée pour téléverser une image.' });
      return;
    }

    const dataUrl = String(req.body?.dataUrl || '');
    const match = dataUrl.match(/^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/=]+)$/);
    if (!match) {
      res.status(400).json({ error: 'Format d’image non pris en charge (PNG, JPG ou WebP requis).' });
      return;
    }
    const buf = Buffer.from(match[2], 'base64');
    if (buf.length > 5 * 1024 * 1024) {
      res.status(413).json({ error: 'L’image dépasse la limite de 5 Mo.' });
      return;
    }
    const detected = detectImageExtension(buf);
    if (!detected) {
      res.status(400).json({ error: 'Signature de fichier image invalide.' });
      return;
    }

    const filename = `${crypto.randomUUID()}.${detected.ext}`;
    const target = path.resolve(UPLOAD_DIR, filename);
    if (!target.startsWith(UPLOAD_DIR + path.sep)) {
      res.status(400).json({ error: 'Chemin de destination invalide.' });
      return;
    }
    fs.writeFileSync(target, buf);
    await logActivity(req.admin!, 'UPLOAD IMAGE', filename, `${Math.round(buf.length / 1024)} Ko`);
    res.status(201).json({ url: `/uploads/${filename}`, sizeBytes: buf.length });
  }),
);

app.post(
  '/api/admin/upload-digital',
  requireAdmin('digital:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const dataBase64 = String(req.body?.dataBase64 || '');
    const originalName = String(req.body?.fileName || 'fichier-digital.bin')
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .slice(0, 80);
    const mimeType = String(req.body?.mimeType || 'application/octet-stream').slice(0, 80);

    if (!dataBase64) {
      res.status(400).json({ error: 'Contenu du fichier manquant.' });
      return;
    }
    const cleanB64 = dataBase64.includes(',') ? dataBase64.split(',')[1] : dataBase64;
    const buf = Buffer.from(cleanB64, 'base64');
    if (buf.length === 0 || buf.length > 10 * 1024 * 1024) {
      res.status(413).json({ error: 'Taille de fichier invalide (max 10 Mo).' });
      return;
    }
    const ext = path.extname(originalName).replace(/[^a-zA-Z0-9.]/g, '').slice(0, 10) || '.bin';
    const id = `df-${crypto.randomUUID().slice(0, 10)}`;
    const storedName = `${id}${ext}`;
    const resolved = path.resolve(DIGITAL_DIR, storedName);
    if (!resolved.startsWith(DIGITAL_DIR + path.sep)) {
      res.status(400).json({ error: 'Chemin invalide.' });
      return;
    }
    fs.writeFileSync(resolved, buf);
    const meta: StoredDigitalFile = {
      id,
      originalName,
      storedName,
      mimeType,
      sizeBytes: buf.length,
      uploadedAt: new Date().toISOString(),
    };
    await insertDigitalFile(meta);
    await logActivity(req.admin!, 'UPLOAD DIGITAL', originalName, `${Math.round(buf.length / 1024)} Ko`);
    res.status(201).json({ file: meta });
  }),
);

// ======================== SITE DRAFT / VISUAL EDITOR / PUBLISH ========================

app.get(
  '/api/admin/site',
  requireAdmin('overview:view'),
  asyncRoute(async (_req, res) => {
    const { draft, published } = await getSiteConfigs();
    res.json({
      draft,
      published,
      hasUnpublishedChanges: hasUnpublishedSiteChanges(draft, published),
    });
  }),
);

app.put(
  '/api/admin/site/draft',
  requireAdmin('site:edit'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const { draft: currentDraft, published } = await getSiteConfigs();
    const nextDraft = sanitizeSiteConfig(req.body || {}, currentDraft);
    await saveSiteConfig('draft', nextDraft);
    await logActivity(
      req.admin!,
      'BROUILLON SITE',
      'Éditeur visuel',
      'Modifications enregistrées en brouillon (non publiées)',
    );
    res.json({
      draft: nextDraft,
      hasUnpublishedChanges: hasUnpublishedSiteChanges(nextDraft, published),
    });
  }),
);

app.post(
  '/api/admin/site/publish',
  requireAdmin('site:publish'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const { draft, published } = await getSiteConfigs();
    const nextVersion = (published.publishedVersion || 1) + 1;
    const nextPublished: SiteContentConfig = {
      ...structuredClone(draft),
      publishedVersion: nextVersion,
      updatedAt: new Date().toISOString(),
      maintenanceMode: published.maintenanceMode,
      maintenanceMessage: draft.maintenanceMessage,
    };
    const nextDraft: SiteContentConfig = {
      ...draft,
      publishedVersion: nextVersion,
    };
    await Promise.all([
      saveSiteConfig('published', nextPublished),
      saveSiteConfig('draft', nextDraft),
    ]);
    await logActivity(
      req.admin!,
      'PUBLICATION SITE',
      `Version v${nextVersion}`,
      'Brouillon publié sur le site public',
    );
    res.json({
      draft: nextDraft,
      published: nextPublished,
      hasUnpublishedChanges: false,
    });
  }),
);

app.post(
  '/api/admin/site/discard-draft',
  requireAdmin('site:edit'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const { published } = await getSiteConfigs();
    const nextDraft = structuredClone(published);
    await saveSiteConfig('draft', nextDraft);
    await logActivity(
      req.admin!,
      'ANNULATION BROUILLON',
      'Éditeur visuel',
      'Brouillon restauré sur la version publiée',
    );
    res.json({
      draft: nextDraft,
      hasUnpublishedChanges: false,
    });
  }),
);

app.put(
  '/api/admin/site/maintenance',
  requireAdmin('maintenance:toggle'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const { draft, published } = await getSiteConfigs();
    const enabled = Boolean(req.body?.maintenanceMode);
    const message = String(req.body?.maintenanceMessage || published.maintenanceMessage)
      .trim()
      .slice(0, 320);
    const nextPublished: SiteContentConfig = {
      ...published,
      maintenanceMode: enabled,
      maintenanceMessage: message,
    };
    const nextDraft: SiteContentConfig = {
      ...draft,
      maintenanceMode: enabled,
      maintenanceMessage: message,
    };
    await Promise.all([
      saveSiteConfig('published', nextPublished),
      saveSiteConfig('draft', nextDraft),
    ]);
    await logActivity(
      req.admin!,
      enabled ? 'MODE MAINTENANCE ACTIVÉ' : 'MODE MAINTENANCE DÉSACTIVÉ',
      'Statut du site',
      enabled ? 'Site public masqué temporairement' : 'Site public remis en ligne',
    );
    res.json({ published: nextPublished, draft: nextDraft });
  }),
);

// ======================== PRODUCTS CRUD (Cloud SQL PostgreSQL) ========================

app.get(
  '/api/admin/products',
  requireAdmin('overview:view'),
  asyncRoute(async (_req, res) => {
    const allProducts = await listProducts(false);
    res.json({ products: allProducts });
  }),
);

app.post(
  '/api/admin/products',
  requireAdmin('products:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const b = req.body || {};
    const allowedCats = ['clothing', 'shoes', 'accessories', 'premium', 'digital'];
    const name = String(b.name || '').trim().slice(0, 120);
    const priceUsd = Number(b.priceUsd);
    const stock = Math.max(0, Math.floor(Number(b.stock) || 0));
    if (name.length < 2 || !Number.isFinite(priceUsd) || priceUsd <= 0) {
      res.status(400).json({ error: 'Nom et prix USD positif requis.' });
      return;
    }
    const gallery: string[] = Array.isArray(b.gallery)
      ? b.gallery.filter((u: unknown) => typeof u === 'string' && isValidSafeUrl(u)).slice(0, 10)
      : [];
    const mainImage =
      typeof b.image === 'string' && isValidSafeUrl(b.image)
        ? b.image
        : gallery[0] || '/src/assets/images/xenyx_watch_chronos_1797679596497.jpg';

    const product: Product = {
      id: `xenyx-${crypto.randomUUID().slice(0, 8)}`,
      name,
      category: (allowedCats.includes(b.category) ? b.category : 'accessories') as Product['category'],
      priceUsd: Math.round(priceUsd * 100) / 100,
      stock,
      image: mainImage,
      gallery: gallery.length > 0 ? gallery : [mainImage],
      description: String(b.description || '').trim().slice(0, 1200),
      sizes: Array.isArray(b.sizes) && b.sizes.length > 0 ? b.sizes.map(String) : ['Unique'],
      colors: Array.isArray(b.colors) && b.colors.length > 0 ? b.colors.map(String) : ['Obsidienne'],
      featured: Boolean(b.featured),
      published: b.published !== false,
      edition: b.edition ? String(b.edition).trim().slice(0, 60) : undefined,
      vendorName: String(b.vendorName || 'Maison XENYX Haïti').trim().slice(0, 80),
      material: String(b.material || 'Matière signature').trim().slice(0, 100),
    };

    const saved = await insertProduct(product);
    await logActivity(req.admin!, 'AJOUT PRODUIT', saved.name, `${saved.priceUsd} USD · Stock ${saved.stock}`);
    res.status(201).json({ product: saved });
  }),
);

app.put(
  '/api/admin/products/:id',
  requireAdmin('products:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const existing = await findProductById(req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Produit introuvable.' });
      return;
    }
    const b = req.body || {};
    const allowedCats = ['clothing', 'shoes', 'accessories', 'premium', 'digital'];
    const gallery: string[] = Array.isArray(b.gallery)
      ? b.gallery.filter((u: unknown) => typeof u === 'string' && isValidSafeUrl(u)).slice(0, 10)
      : existing.gallery;

    const updated: Product = {
      ...existing,
      name: typeof b.name === 'string' ? b.name.trim().slice(0, 120) || existing.name : existing.name,
      category: allowedCats.includes(b.category) ? b.category : existing.category,
      priceUsd:
        b.priceUsd !== undefined && Number.isFinite(Number(b.priceUsd)) && Number(b.priceUsd) > 0
          ? Math.round(Number(b.priceUsd) * 100) / 100
          : existing.priceUsd,
      stock:
        b.stock !== undefined && Number.isFinite(Number(b.stock))
          ? Math.max(0, Math.floor(Number(b.stock)))
          : existing.stock,
      image:
        typeof b.image === 'string' && isValidSafeUrl(b.image)
          ? b.image
          : gallery[0] || existing.image,
      gallery: gallery.length > 0 ? gallery : existing.gallery,
      description:
        typeof b.description === 'string' ? b.description.trim().slice(0, 1200) : existing.description,
      sizes: Array.isArray(b.sizes) && b.sizes.length > 0 ? b.sizes.map(String) : existing.sizes,
      colors: Array.isArray(b.colors) && b.colors.length > 0 ? b.colors.map(String) : existing.colors,
      featured: typeof b.featured === 'boolean' ? b.featured : existing.featured,
      published: typeof b.published === 'boolean' ? b.published : existing.published,
      edition: typeof b.edition === 'string' ? b.edition.trim().slice(0, 60) || undefined : existing.edition,
      vendorName:
        typeof b.vendorName === 'string'
          ? b.vendorName.trim().slice(0, 80) || existing.vendorName
          : existing.vendorName,
      material:
        typeof b.material === 'string' ? b.material.trim().slice(0, 100) : existing.material,
    };
    const saved = await updateProduct(existing.id, updated);
    await logActivity(
      req.admin!,
      'MODIFICATION PRODUIT',
      updated.name,
      `Publié: ${updated.published ? 'Oui' : 'Non'}`,
    );
    res.json({ product: saved ?? updated });
  }),
);

app.delete(
  '/api/admin/products/:id',
  requireAdmin('products:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const removed = await deleteProduct(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'Produit introuvable.' });
      return;
    }
    await logActivity(req.admin!, 'SUPPRESSION PRODUIT', removed.name, `ID ${removed.id}`);
    res.json({ ok: true });
  }),
);

// ======================== DIGITAL STORE CRUD ========================

app.get(
  '/api/admin/digital',
  requireAdmin('overview:view'),
  asyncRoute(async (_req, res) => {
    const [digs, files] = await Promise.all([listDigitalProducts(false), listDigitalFiles()]);
    res.json({ digitalProducts: digs, digitalFiles: files });
  }),
);

app.post(
  '/api/admin/digital',
  requireAdmin('digital:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const b = req.body || {};
    const title = String(b.title || '').trim().slice(0, 120);
    const priceUsd = Number(b.priceUsd);
    if (title.length < 2 || !Number.isFinite(priceUsd) || priceUsd <= 0) {
      res.status(400).json({ error: 'Titre et prix positif requis.' });
      return;
    }
    const item: DigitalProduct = {
      id: `dig-${crypto.randomUUID().slice(0, 8)}`,
      title,
      category: ['ebooks', 'guides', 'templates', 'wallpapers', 'designs'].includes(b.category)
        ? b.category
        : 'templates',
      priceUsd: Math.round(priceUsd * 100) / 100,
      format: String(b.format || 'PDF').trim().slice(0, 60),
      fileSize: String(b.fileSize || '—').trim().slice(0, 30),
      license: String(b.license || 'Usage personnel').trim().slice(0, 80),
      description: String(b.description || '').trim().slice(0, 1000),
      accent: ['violet', 'blue', 'gold'].includes(b.accent) ? b.accent : 'violet',
      coverImage: b.coverImage && isValidSafeUrl(b.coverImage) ? b.coverImage : undefined,
      fileId: typeof b.fileId === 'string' && b.fileId ? b.fileId : undefined,
      fileName: typeof b.fileName === 'string' && b.fileName ? b.fileName : undefined,
      published: b.published !== false,
      highlights: Array.isArray(b.highlights) ? b.highlights.map(String).slice(0, 6) : [],
    };
    const saved = await insertDigitalProduct(item);
    await logActivity(req.admin!, 'AJOUT DIGITAL', saved.title, `${saved.priceUsd} USD`);
    res.status(201).json({ item: saved });
  }),
);

app.put(
  '/api/admin/digital/:id',
  requireAdmin('digital:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const existing = await findDigitalProductById(req.params.id);
    if (!existing) {
      res.status(404).json({ error: 'Produit numérique introuvable.' });
      return;
    }
    const b = req.body || {};
    const updated: DigitalProduct = {
      ...existing,
      title: typeof b.title === 'string' ? b.title.trim().slice(0, 120) || existing.title : existing.title,
      priceUsd:
        b.priceUsd !== undefined && Number(b.priceUsd) > 0
          ? Math.round(Number(b.priceUsd) * 100) / 100
          : existing.priceUsd,
      category: ['ebooks', 'guides', 'templates', 'wallpapers', 'designs'].includes(b.category)
        ? b.category
        : existing.category,
      format: typeof b.format === 'string' ? b.format.trim().slice(0, 60) : existing.format,
      fileSize: typeof b.fileSize === 'string' ? b.fileSize.trim().slice(0, 30) : existing.fileSize,
      license: typeof b.license === 'string' ? b.license.trim().slice(0, 80) : existing.license,
      description:
        typeof b.description === 'string' ? b.description.trim().slice(0, 1000) : existing.description,
      accent: ['violet', 'blue', 'gold'].includes(b.accent) ? b.accent : existing.accent,
      fileId: typeof b.fileId === 'string' ? b.fileId || undefined : existing.fileId,
      fileName: typeof b.fileName === 'string' ? b.fileName || undefined : existing.fileName,
      published: typeof b.published === 'boolean' ? b.published : existing.published,
      highlights: Array.isArray(b.highlights) ? b.highlights.map(String).slice(0, 6) : existing.highlights,
    };
    const saved = await updateDigitalProduct(existing.id, updated);
    await logActivity(req.admin!, 'MODIFICATION DIGITAL', updated.title, `${updated.priceUsd} USD`);
    res.json({ item: saved ?? updated });
  }),
);

app.delete(
  '/api/admin/digital/:id',
  requireAdmin('digital:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const removed = await deleteDigitalProduct(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'Produit numérique introuvable.' });
      return;
    }
    await logActivity(req.admin!, 'SUPPRESSION DIGITAL', removed.title, `ID ${removed.id}`);
    res.json({ ok: true });
  }),
);

// ======================== ORDERS ========================

app.get(
  '/api/admin/orders',
  requireAdmin('orders:view'),
  asyncRoute(async (_req, res) => {
    const allOrders = await listOrders();
    res.json({ orders: allOrders });
  }),
);

app.put(
  '/api/admin/orders/:id/status',
  requireAdmin('orders:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const ord = await findOrderById(req.params.id);
    if (!ord) {
      res.status(404).json({ error: 'Commande introuvable.' });
      return;
    }
    const allowed: OrderStatus[] = [
      'En attente',
      'Confirmée',
      'En préparation',
      'Expédiée',
      'Livrée',
      'Annulée',
    ];
    const nextStatus = String(req.body?.orderStatus || '') as OrderStatus;
    if (!allowed.includes(nextStatus)) {
      res.status(400).json({ error: 'Statut de commande invalide.' });
      return;
    }
    const nextPaymentStatus: OrderRecord['paymentStatus'] =
      req.body?.paymentStatus === 'confirmed' ||
      nextStatus === 'Confirmée' ||
      nextStatus === 'Livrée'
        ? 'confirmed'
        : ord.paymentStatus;
    const saved = await updateOrderStatus(ord.id, nextStatus, nextPaymentStatus);
    if (ord.customerId) {
      const cust = await findCustomerById(ord.customerId);
      if (cust) {
        await updateCustomer(cust.id, {
          notifications: [
            {
              id: `notif-ord-${Date.now()}`,
              title: `Commande ${ord.id} : ${nextStatus}`,
              message: `Le statut de votre commande est passé à « ${nextStatus} ».`,
              createdAt: new Date().toISOString(),
              read: false,
            },
            ...(Array.isArray(cust.notifications) ? cust.notifications : []),
          ],
        });
      }
    }
    await logActivity(req.admin!, 'STATUT COMMANDE', ord.id, `Nouveau statut : ${nextStatus}`);
    res.json({ order: saved ?? { ...ord, orderStatus: nextStatus, paymentStatus: nextPaymentStatus } });
  }),
);

// ======================== USERS & ADMINS RBAC ========================

app.get(
  '/api/admin/users',
  requireAdmin('users:view'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const canSeeAdmins = hasPermission(req.admin!.role, 'admins:manage');
    const [allCustomers, allOrders, allAdmins] = await Promise.all([
      listCustomers(),
      listOrders(),
      canSeeAdmins ? listAdmins() : Promise.resolve([]),
    ]);
    res.json({
      customers: allCustomers.map((c) => toCustomerView(c, allOrders)),
      admins: canSeeAdmins ? allAdmins.map(toAdminView) : [],
    });
  }),
);

app.put(
  '/api/admin/customers/:id',
  requireAdmin('users:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const cust = await findCustomerById(req.params.id);
    if (!cust) {
      res.status(404).json({ error: 'Client introuvable.' });
      return;
    }
    const patch: Partial<Pick<StoredCustomer, 'active' | 'vipTier' | 'rewardPoints'>> = {};
    if (typeof req.body?.active === 'boolean') {
      patch.active = req.body.active;
      if (!req.body.active) await revokeSubjectSessionRows('customer', cust.id);
    }
    if (['SILVER', 'GOLD', 'INFINITY'].includes(req.body?.vipTier)) {
      patch.vipTier = req.body.vipTier;
    }
    if (req.body?.rewardPoints !== undefined && Number.isFinite(Number(req.body.rewardPoints))) {
      patch.rewardPoints = Math.max(0, Math.floor(Number(req.body.rewardPoints)));
    }
    const updated = (await updateCustomer(cust.id, patch)) ?? { ...cust, ...patch };
    const allOrders = await listOrders();
    await logActivity(
      req.admin!,
      'MISE À JOUR CLIENT',
      updated.email,
      `VIP: ${updated.vipTier} · Actif: ${updated.active ? 'Oui' : 'Non'}`,
    );
    res.json({ customer: toCustomerView(updated, allOrders) });
  }),
);

app.post(
  '/api/admin/admins',
  requireAdmin('admins:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const role = String(req.body?.role || 'MODERATOR') as AdminRole;
    const allowedRoles: AdminRole[] = [
      'SUPER_ADMIN',
      'ADMIN',
      'PRODUCT_MANAGER',
      'ORDER_MANAGER',
      'MODERATOR',
      'SUPPORT',
    ];

    if (name.length < 2 || !validateEmail(email) || password.length < 8) {
      res.status(400).json({ error: 'Nom, e-mail valide et mot de passe (min. 8 caractères) requis.' });
      return;
    }
    if (!allowedRoles.includes(role)) {
      res.status(400).json({ error: 'Rôle invalide.' });
      return;
    }
    if (await findAdminByEmail(email)) {
      res.status(409).json({ error: 'Cet administrateur existe déjà.' });
      return;
    }
    const newAdmin: StoredAdmin = {
      id: `adm-${crypto.randomUUID().slice(0, 8)}`,
      name: name.slice(0, 80),
      email,
      role,
      active: true,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
      lastLoginAt: null,
    };
    await insertAdmin(newAdmin);
    await logActivity(req.admin!, 'NOUVEL ADMIN', newAdmin.email, `Rôle attribué : ${role}`);
    res.status(201).json({ admin: toAdminView(newAdmin) });
  }),
);

app.put(
  '/api/admin/admins/:id',
  requireAdmin('admins:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const target = await findAdminById(req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Administrateur introuvable.' });
      return;
    }
    const allowedRoles: AdminRole[] = [
      'SUPER_ADMIN',
      'ADMIN',
      'PRODUCT_MANAGER',
      'ORDER_MANAGER',
      'MODERATOR',
      'SUPPORT',
    ];
    const patch: Partial<Pick<StoredAdmin, 'active' | 'role'>> = {};
    if (typeof req.body?.active === 'boolean') {
      if (target.id === req.admin!.id && !req.body.active) {
        res.status(400).json({ error: 'Vous ne pouvez pas désactiver votre propre compte actif.' });
        return;
      }
      patch.active = req.body.active;
      if (!req.body.active) await revokeSubjectSessionRows('admin', target.id);
    }
    if (allowedRoles.includes(req.body?.role)) {
      if (target.id === req.admin!.id && req.body.role !== 'SUPER_ADMIN') {
        res.status(400).json({ error: 'Impossible de retirer votre propre rôle Super administrateur.' });
        return;
      }
      patch.role = req.body.role;
      await revokeSubjectSessionRows('admin', target.id);
    }
    const updated = (await updateAdmin(target.id, patch)) ?? { ...target, ...patch };
    await logActivity(
      req.admin!,
      'MODIFICATION ADMIN',
      updated.email,
      `Rôle: ${updated.role} · Actif: ${updated.active ? 'Oui' : 'Non'}`,
    );
    res.json({ admin: toAdminView(updated) });
  }),
);

app.post(
  '/api/admin/admins/:id/revoke',
  requireAdmin('admins:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const target = await findAdminById(req.params.id);
    if (!target) {
      res.status(404).json({ error: 'Administrateur introuvable.' });
      return;
    }
    await revokeSubjectSessionRows('admin', target.id);
    await logActivity(req.admin!, 'RÉVOCATION SESSIONS', target.email, 'Toutes les sessions actives révoquées');
    res.json({ ok: true });
  }),
);

// ======================== PREMIUM PROGRAM ========================

app.get(
  '/api/admin/premium',
  requireAdmin('overview:view'),
  asyncRoute(async (_req, res) => {
    const [tiers, allCustomers, allOrders] = await Promise.all([
      listVipTiers(),
      listCustomers(),
      listOrders(),
    ]);
    res.json({
      vipTiers: tiers,
      vipMembers: allCustomers.map((c) => toCustomerView(c, allOrders)),
    });
  }),
);

app.put(
  '/api/admin/premium/:tierId',
  requireAdmin('premium:manage'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const tier = await findVipTierById(req.params.tierId as VipTierId);
    if (!tier) {
      res.status(404).json({ error: 'Niveau VIP introuvable.' });
      return;
    }
    const b = req.body || {};
    if (b.discountPercent !== undefined && Number.isFinite(Number(b.discountPercent))) {
      tier.discountPercent = Math.max(0, Math.min(80, Number(b.discountPercent)));
    }
    if (b.monthlyFeeUsd !== undefined && Number.isFinite(Number(b.monthlyFeeUsd))) {
      tier.monthlyFeeUsd = Math.max(0, Number(b.monthlyFeeUsd));
    }
    if (typeof b.tagline === 'string') tier.tagline = b.tagline.trim().slice(0, 180);
    if (typeof b.exclusiveNote === 'string') tier.exclusiveNote = b.exclusiveNote.trim().slice(0, 240);
    if (Array.isArray(b.perks)) {
      tier.perks = b.perks.map((p: unknown) => String(p).trim()).filter(Boolean).slice(0, 10);
    }
    const saved = await updateVipTier(tier);
    await logActivity(
      req.admin!,
      'PROGRAMME PREMIUM',
      tier.id,
      `Remise ${tier.discountPercent}% · $${tier.monthlyFeeUsd}/mois`,
    );
    res.json({ tier: saved ?? tier });
  }),
);

// ======================== COMMUNITY MODERATION ========================

app.get(
  '/api/admin/community',
  requireAdmin('community:moderate'),
  asyncRoute(async (_req, res) => {
    const allPosts = await listPosts();
    res.json({ posts: allPosts });
  }),
);

app.post(
  '/api/admin/community/:id/clear-reports',
  requireAdmin('community:moderate'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const post = await findPostById(req.params.id);
    if (!post) {
      res.status(404).json({ error: 'Publication introuvable.' });
      return;
    }
    const saved = await updatePost(post.id, { reports: 0 });
    await logActivity(req.admin!, 'SIGNALEMENTS LEVÉS', post.title, 'Publication validée');
    res.json({ post: saved ?? { ...post, reports: 0 } });
  }),
);

app.delete(
  '/api/admin/community/:id',
  requireAdmin('community:moderate'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const removed = await deletePost(req.params.id);
    if (!removed) {
      res.status(404).json({ error: 'Publication introuvable.' });
      return;
    }
    await logActivity(req.admin!, 'SUPPRESSION POST', removed.title, `Auteur : ${removed.author}`);
    res.json({ ok: true });
  }),
);

app.delete(
  '/api/admin/community/:postId/comments/:commentId',
  requireAdmin('community:moderate'),
  asyncRoute<AdminRequest>(async (req, res) => {
    const post = await findPostById(req.params.postId);
    if (!post) {
      res.status(404).json({ error: 'Publication introuvable.' });
      return;
    }
    const nextComments = (Array.isArray(post.comments) ? post.comments : []).filter(
      (c) => c.id !== req.params.commentId,
    );
    const saved = await updatePost(post.id, { comments: nextComments });
    await logActivity(
      req.admin!,
      'SUPPRESSION COMMENTAIRE',
      post.title,
      `ID ${req.params.commentId}`,
    );
    res.json({ post: saved ?? { ...post, comments: nextComments } });
  }),
);

// ======================== AUDIT LOGS & BACKUPS ========================

app.get(
  '/api/admin/audit',
  requireAdmin('audit:view'),
  asyncRoute(async (_req, res) => {
    const logs = await listAuditLogs(300);
    res.json({ auditLogs: logs });
  }),
);

app.get(
  '/api/admin/backup',
  requireAdmin('backups:export'),
  asyncRoute<AdminRequest>(async (req, res) => {
    await logActivity(
      req.admin!,
      'EXPORT SAUVEGARDE',
      'Base de données PostgreSQL',
      'Téléchargement sauvegarde sans mots de passe',
    );
    const [allAdmins, allCustomers, allOrders, allProducts, allDigital, vends, tiers, allPosts, siteConfigs, logs] =
      await Promise.all([
        listAdmins(),
        listCustomers(),
        listOrders(),
        listProducts(false),
        listDigitalProducts(false),
        listVendors(),
        listVipTiers(),
        listPosts(),
        getSiteConfigs(),
        listAuditLogs(300),
      ]);
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="xenyx-backup-${new Date().toISOString().slice(0, 10)}.json"`,
    );
    res.json({
      exportedAt: new Date().toISOString(),
      app: 'XENYX INFINYX PRIME',
      admins: allAdmins.map(toAdminView),
      customers: allCustomers.map((c) => toCustomerView(c, allOrders)),
      products: allProducts,
      digitalProducts: allDigital,
      vendors: vends,
      vipTiers: tiers,
      orders: allOrders,
      posts: allPosts,
      siteDraft: siteConfigs.draft,
      sitePublished: siteConfigs.published,
      auditLogs: logs,
    });
  }),
);

// ======================== VITE / STATIC FRONTEND ========================

async function startServer() {
  if (!IS_PROD) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`XENYX INFINYX PRIME server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
