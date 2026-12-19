'use strict';
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const multer = require('multer');
const rateLimit = require('express-rate-limit');

const env = require('./config/env');
const db = require('./config/db');
const { notFound, errorHandler } = require('./middleware/error-handler');
const { authenticate, authorize } = require('./middleware/auth');
const asyncHandler = require('./utils/async-handler');
const HttpError = require('./utils/http-error');
const { sha256Buffer } = require('./services/hash.service');
const ledger = require('./services/blockchain-ledger.service');

fs.mkdirSync(env.uploadDir, { recursive: true });
const uploadStorage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, env.uploadDir),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase().replace(/[^a-z0-9.]/g, '');
    cb(null, crypto.randomUUID() + (ext || '.bin'));
  },
});

const invoiceUpload = multer({
  storage: uploadStorage,
  limits: { fileSize: env.maxUploadMb * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['application/pdf', 'image/jpeg', 'image/png', 'text/plain', 'text/csv', 'application/json'];
    const ok = allowed.includes(file.mimetype);
    cb(ok ? null : new HttpError(400, 'Accepted invoice file types: PDF, JPG, PNG, TXT, CSV, JSON.'), ok);
  },
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, frameguard: false, crossOriginEmbedderPolicy: false, crossOriginResourcePolicy: false }));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

const prefix = env.apiPrefix;
app.use(prefix, rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));
app.use(require('./middleware/audit-trail'));

app.get('/health', async (_req, res) => {
  try {
    const isLocal = env.blockchainMode === 'local' || Number(env.polygonChainId) === 31337;
    res.json({
      status: 'ok',
      service: 'AgriSettleX API',
      database: await db.health(),
      blockchain: {
        mode: isLocal ? 'local' : 'amoy',
        isLocalDemo: isLocal,
        network: isLocal ? 'Hardhat Local EVM' : 'Polygon Amoy',
        chainId: env.polygonChainId,
      },
      environment: env.nodeEnv,
    });
  } catch (e) {
    res.status(503).json({ status: 'degraded', database: { connected: false }, message: e.message || 'Check database configuration.' });
  }
});

app.use(`${prefix}/auth`, require('./routes/auth.routes'));
app.use(`${prefix}/listings`, require('./routes/listings.routes'));
app.use(`${prefix}/blockchain`, require('./routes/blockchain.routes'));

app.get(
  `${prefix}/dashboard/overview`,
  authenticate,
  asyncHandler(async (req, res) => {
    const id = req.user.sub;
    const role = req.user.role;
    const { rows: crops } = await db.query(`SELECT COUNT(*) total,COALESCE(SUM(quantity),0) quantity FROM crop_listings WHERE farmer_id=?`, [id]);
    const { rows: invoices } = await db.query(`SELECT COUNT(*) total,COALESCE(SUM(amount),0) amount FROM invoices WHERE issuer_id=?`, [id]);
    const { rows: obligations } = await db.query(`SELECT COALESCE(SUM(amount),0) amount,COUNT(*) total FROM financial_obligations WHERE debtor_id=? AND status IN ('pending','proposed')`, [id]);
    const { rows: agreements } = await db.query(`SELECT COUNT(*) total FROM agreements WHERE farmer_id=? OR buyer_id=?`, [id, id]);
    res.json({
      role,
      metrics: {
        cropListings: crops[0]?.total || 0,
        listedQuantity: crops[0]?.quantity || 0,
        invoices: invoices[0]?.total || 0,
        invoicedAmount: invoices[0]?.amount || 0,
        pendingPayables: obligations[0]?.amount || 0,
        pendingObligations: obligations[0]?.total || 0,
        agreements: agreements[0]?.total || 0,
      },
    });
  })
);

// Agreements
app.get(
  `${prefix}/agreements`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT a.*,f.name farmer_name,b.name buyer_name,l.crop_name,
              COALESCE((SELECT sh.status FROM shipments sh WHERE sh.agreement_id=a.agreement_id ORDER BY sh.shipment_id DESC LIMIT 1),'pending') AS delivery_status,
              (SELECT dc.received_quantity FROM delivery_confirmations dc JOIN shipments sh2 ON sh2.shipment_id=dc.shipment_id WHERE sh2.agreement_id=a.agreement_id ORDER BY dc.confirmation_id DESC LIMIT 1) AS received_quantity
       FROM agreements a
       JOIN users f ON f.user_id=a.farmer_id
       JOIN users b ON b.user_id=a.buyer_id
       JOIN crop_listings l ON l.listing_id=a.listing_id
       WHERE a.farmer_id=? OR a.buyer_id=? OR ?='admin'
       ORDER BY a.created_at DESC`,
      [req.user.sub, req.user.sub, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.post(
  `${prefix}/agreements`,
  authenticate,
  authorize('buyer', 'admin'),
  asyncHandler(async (req, res) => {
    const listingId = Number(String(req.body?.listingId || '').replace(/^CRP-/i, ''));
    const quantity = Number(req.body?.quantity);
    const deliveryDate = req.body?.deliveryDate ? String(req.body.deliveryDate).trim() : null;
    if (!Number.isInteger(listingId) || listingId <= 0 || !Number.isFinite(quantity) || quantity <= 0) {
      throw new HttpError(400, 'A valid listingId and positive quantity are required.');
    }
    const { rows: listingRows } = await db.query('SELECT * FROM crop_listings WHERE listing_id = ?', [listingId]);
    const listing = listingRows[0];
    if (!listing) throw new HttpError(404, 'Crop listing not found.');
    if (quantity > Number(listing.quantity)) {
      throw new HttpError(400, `Requested quantity (${quantity}) exceeds available lot quantity (${listing.quantity}).`);
    }
    const buyerId = req.user.role === 'admin' && req.body?.buyerId ? Number(req.body.buyerId) : Number(req.user.sub);
    if (buyerId === Number(listing.farmer_id)) {
      throw new HttpError(400, 'Farmer and buyer must be distinct participants.');
    }

    const ins = await db.query(
      `INSERT INTO agreements(listing_id, farmer_id, buyer_id, agreed_quantity, agreed_price, delivery_date, status)
       VALUES(?,?,?,?,?,?,?)`,
      [listing.listing_id, listing.farmer_id, buyerId, quantity, listing.expected_price, deliveryDate, 'pending']
    );
    const agreementId = ins.insertId;
    const trackingRef = `AGX-SHP-${agreementId}`;
    await db.query(
      `INSERT INTO shipments(agreement_id, transporter_id, tracking_reference, status) VALUES(?,?,?,?)`,
      [agreementId, 7, trackingRef, 'pending']
    ).catch(() => {});

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'agreement',
        entityId: `AGR-${agreementId}`,
        eventType: 'AGREEMENT_CREATED',
        actorUserId: req.user.sub,
        details: { agreementId, listingId: listing.listing_id, quantity, unitPrice: listing.expected_price },
      });
    } catch (err) {
      blockchainError = err.message;
    }

    res.status(201).json({
      item: {
        agreement_id: agreementId,
        listing_id: listing.listing_id,
        farmer_id: listing.farmer_id,
        buyer_id: buyerId,
        agreed_quantity: quantity,
        agreed_price: Number(listing.expected_price),
        delivery_date: deliveryDate,
        status: 'pending',
        delivery_status: 'pending',
        crop_name: listing.crop_name,
      },
      blockchainEvent,
      blockchainError,
    });
  })
);

app.post(
  `${prefix}/agreements/:id/accept`,
  authenticate,
  authorize('farmer', 'buyer', 'admin'),
  asyncHandler(async (req, res) => {
    const id = Number(String(req.params.id).replace(/^AGR-/i, ''));
    const { rows } = await db.query('SELECT * FROM agreements WHERE agreement_id = ?', [id]);
    const agr = rows[0];
    if (!agr) throw new HttpError(404, 'Agreement not found.');
    if (req.user.role !== 'admin' && Number(agr.farmer_id) !== Number(req.user.sub) && Number(agr.buyer_id) !== Number(req.user.sub)) {
      throw new HttpError(403, 'You are not a participant in this agreement.');
    }
    await db.query('UPDATE agreements SET status = ? WHERE agreement_id = ?', ['approved', agr.agreement_id]);
    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'agreement',
        entityId: `AGR-${agr.agreement_id}`,
        eventType: 'AGREEMENT_ACCEPTED',
        actorUserId: req.user.sub,
        details: { agreementId: agr.agreement_id, quantity: agr.agreed_quantity, price: agr.agreed_price },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({ item: { ...agr, status: 'approved' }, blockchainEvent, blockchainError });
  })
);

app.post(
  `${prefix}/agreements/:id/confirm-delivery`,
  authenticate,
  authorize('buyer', 'warehouse', 'admin'),
  asyncHandler(async (req, res) => {
    const id = Number(String(req.params.id).replace(/^AGR-/i, ''));
    const { rows } = await db.query('SELECT * FROM agreements WHERE agreement_id = ?', [id]);
    const agr = rows[0];
    if (!agr) throw new HttpError(404, 'Agreement not found.');
    if (req.user.role === 'buyer' && Number(agr.buyer_id) !== Number(req.user.sub)) {
      throw new HttpError(403, 'Only the assigned buyer can confirm delivery for this agreement.');
    }
    const upd = await db.query('UPDATE shipments SET status = ? WHERE agreement_id = ?', ['delivered', agr.agreement_id]);
    if (!upd.affectedRows) {
      await db.query(
        'INSERT INTO shipments(agreement_id, transporter_id, tracking_reference, status) VALUES(?,?,?,?)',
        [agr.agreement_id, 7, `AGX-SHP-${agr.agreement_id}`, 'delivered']
      );
    }
    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'agreement',
        entityId: `AGR-${agr.agreement_id}`,
        eventType: 'DELIVERY_CONFIRMED',
        actorUserId: req.user.sub,
        details: { agreementId: agr.agreement_id, confirmedQuantity: agr.agreed_quantity },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({ item: { ...agr, deliveryConfirmed: true, delivery_status: 'delivered' }, blockchainEvent, blockchainError });
  })
);

// Invoices: list, duplicate screen, private upload + SHA-256 + anchor, authorized download, buyer review
app.get(
  `${prefix}/invoices`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT i.*,a.farmer_id,a.buyer_id,u.name issuer_name,b.name buyer_name,
              ba.transaction_hash,ba.block_number,ba.contract_address,ba.chain_id,
              COALESCE(ba.status,'not_anchored') AS blockchain_status
       FROM invoices i
       JOIN agreements a ON a.agreement_id=i.agreement_id
       JOIN users u ON u.user_id=i.issuer_id
       LEFT JOIN users b ON b.user_id=a.buyer_id
       LEFT JOIN blockchain_anchors ba ON ba.document_hash=i.document_hash
       WHERE i.issuer_id=? OR a.buyer_id=? OR ?='admin' OR ?='financier'
       ORDER BY i.created_at DESC`,
      [req.user.sub, req.user.sub, req.user.role, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.get(
  `${prefix}/invoices/check-duplicate`,
  authenticate,
  authorize('financier', 'farmer', 'buyer', 'admin'),
  asyncHandler(async (req, res) => {
    const query = String(req.query?.query || '').trim();
    if (!query) throw new HttpError(400, 'query parameter (invoice number or SHA-256 hash) is required.');
    const isHash = ledger.HASH.test(query);
    const normalized = isHash ? query.toLowerCase() : query;
    const { rows: matches } = await db.query(
      `SELECT i.invoice_id,i.invoice_number,i.amount,i.status,i.document_hash,u.name AS issuer_name,
              ba.status AS blockchain_status,ba.transaction_hash
       FROM invoices i
       LEFT JOIN users u ON u.user_id=i.issuer_id
       LEFT JOIN blockchain_anchors ba ON ba.document_hash=i.document_hash
       WHERE LOWER(i.invoice_number)=LOWER(?) OR LOWER(COALESCE(i.document_hash,''))=LOWER(?)`,
      [normalized, normalized]
    );
    let verifiedOnChain = false;
    let blockchainError = null;
    const hashToCheck = isHash ? normalized : matches[0]?.document_hash || null;
    if (hashToCheck && ledger.HASH.test(hashToCheck)) {
      try {
        const blockchainSvc = require('./services/blockchain.service');
        verifiedOnChain = await blockchainSvc.verifyDocument(hashToCheck);
      } catch (err) {
        blockchainError = err.message;
      }
    }
    const duplicateDetected = matches.length > 0 || verifiedOnChain;
    const netLabel =
      env.blockchainMode === 'local' || Number(env.polygonChainId) === 31337
        ? 'local Hardhat EVM (LOCAL BLOCKCHAIN DEMO)'
        : 'Polygon Amoy';
    res.json({
      query,
      isHashQuery: isHash,
      duplicateDetected,
      matches,
      verifiedOnChain,
      blockchainError,
      summary: duplicateDetected
        ? `Matched ${matches.length} registry record(s)${verifiedOnChain ? ` and confirmed existing SHA-256 fingerprint on ${netLabel}` : ''}.`
        : 'No matching invoice number or document fingerprint found in database or smart contract.',
    });
  })
);

app.post(
  `${prefix}/invoices`,
  authenticate,
  authorize('farmer', 'admin'),
  invoiceUpload.single('document'),
  asyncHandler(async (req, res) => {
    if (!req.file) throw new HttpError(400, 'Invoice document file is required.');
    const safeCleanup = () => {
      try {
        if (req.file?.path && fs.existsSync(req.file.path)) fs.unlinkSync(req.file.path);
      } catch {}
    };

    const agreementId = Number(String(req.body.agreementId || '1').replace(/^AGR-/i, ''));
    const invoiceNumber = String(req.body.invoiceNumber || '').trim();
    const amount = Number(req.body.amount);
    const dueDate = req.body.dueDate ? String(req.body.dueDate).trim() : null;
    const autoAnchor = req.body.autoAnchor !== 'false';

    if (!invoiceNumber || !Number.isFinite(amount) || amount <= 0 || !Number.isInteger(agreementId) || agreementId <= 0) {
      safeCleanup();
      throw new HttpError(400, 'agreementId, invoiceNumber, and a positive amount are required.');
    }

    const { rows: agRows } = await db.query('SELECT * FROM agreements WHERE agreement_id = ?', [agreementId]);
    if (!agRows[0]) {
      safeCleanup();
      throw new HttpError(400, 'Referenced purchase agreement does not exist.');
    }
    if (req.user.role !== 'admin' && Number(agRows[0].farmer_id) !== Number(req.user.sub)) {
      safeCleanup();
      throw new HttpError(403, 'You can only upload invoices for your own purchase agreements.');
    }

    const documentHash = sha256Buffer(fs.readFileSync(req.file.path));
    const { rows: dup } = await db.query(
      'SELECT invoice_id, invoice_number, status FROM invoices WHERE document_hash = ? OR (issuer_id = ? AND invoice_number = ?)',
      [documentHash, req.user.sub, invoiceNumber]
    );
    if (dup.length) {
      safeCleanup();
      return res.status(409).json({
        error: 'Duplicate invoice fingerprint or invoice number detected. Upload blocked to prevent double financing.',
        duplicateOf: dup[0],
        documentHash,
      });
    }

    const storageKey = path.basename(req.file.path);
    const originalFileName = path.basename(req.file.originalname || 'invoice');

    const insertRes = await db.query(
      `INSERT INTO invoices(agreement_id, issuer_id, invoice_number, amount, due_date, document_hash, storage_key, original_file_name, status)
       VALUES(?,?,?,?,?,?,?,?,?)`,
      [agreementId, req.user.sub, invoiceNumber, amount, dueDate, documentHash, storageKey, originalFileName, 'pending']
    );

    let anchor = null;
    let blockchainError = null;
    let blockchainStatus = 'not_anchored';

    if (autoAnchor) {
      try {
        anchor = await ledger.anchorDocumentAndPersist({
          entityType: 'invoice',
          entityId: invoiceNumber,
          documentHash,
          actorUserId: req.user.sub,
        });
        blockchainStatus = 'confirmed';
      } catch (err) {
        blockchainError = err.message;
        blockchainStatus = err.status === 503 ? 'not_anchored' : 'failed';
      }
    }

    res.status(201).json({
      item: {
        invoice_id: insertRes.insertId,
        agreement_id: agreementId,
        issuer_id: req.user.sub,
        invoice_number: invoiceNumber,
        amount,
        due_date: dueDate,
        document_hash: documentHash,
        original_file_name: originalFileName,
        status: 'pending',
        blockchain_status: blockchainStatus,
        transaction_hash: anchor?.transactionHash || null,
        block_number: anchor?.blockNumber || null,
        contract_address: anchor?.contractAddress || null,
      },
      documentHash,
      storedPrivately: true,
      anchored: Boolean(anchor),
      blockchainStatus,
      anchor,
      blockchainError,
    });
  })
);

app.get(
  `${prefix}/invoices/:id/document`,
  authenticate,
  asyncHandler(async (req, res) => {
    const rawId = String(req.params.id);
    const numId = Number(rawId);
    const { rows } = await db.query(
      'SELECT i.*, a.buyer_id FROM invoices i JOIN agreements a ON a.agreement_id=i.agreement_id WHERE i.invoice_id = ? OR i.invoice_number = ?',
      [Number.isFinite(numId) ? numId : -1, rawId]
    );
    const inv = rows[0];
    if (!inv || !inv.storage_key) throw new HttpError(404, 'Invoice document not found.');
    const allowed =
      req.user.role === 'admin' ||
      Number(inv.issuer_id) === Number(req.user.sub) ||
      Number(inv.buyer_id) === Number(req.user.sub);
    if (!allowed) throw new HttpError(403, 'You do not have permission to access this private invoice file.');

    const baseDir = path.resolve(env.uploadDir);
    const filePath = path.resolve(baseDir, path.basename(inv.storage_key));
    if (!filePath.startsWith(baseDir + path.sep) || !fs.existsSync(filePath)) {
      throw new HttpError(404, 'Stored private invoice file is unavailable.');
    }
    res.download(filePath, inv.original_file_name || 'invoice-document');
  })
);

app.post(
  `${prefix}/invoices/:id/review`,
  authenticate,
  authorize('buyer', 'admin'),
  asyncHandler(async (req, res) => {
    const decision = String(req.body?.decision || '').toLowerCase();
    if (!['accepted', 'disputed', 'rejected'].includes(decision)) {
      throw new HttpError(400, 'decision must be accepted, disputed, or rejected.');
    }
    const rawId = String(req.params.id);
    const numId = Number(rawId);
    const { rows } = await db.query(
      'SELECT i.*, a.buyer_id FROM invoices i JOIN agreements a ON a.agreement_id=i.agreement_id WHERE i.invoice_id = ? OR i.invoice_number = ?',
      [Number.isFinite(numId) ? numId : -1, rawId]
    );
    const inv = rows[0];
    if (!inv) throw new HttpError(404, 'Invoice not found.');
    if (req.user.role !== 'admin' && Number(inv.buyer_id) !== Number(req.user.sub)) {
      throw new HttpError(403, 'Only the buyer on this agreement can review the invoice.');
    }
    await db.query('UPDATE invoices SET status = ? WHERE invoice_id = ?', [decision, inv.invoice_id]);
    const eventType = decision === 'accepted' ? 'INVOICE_ACCEPTED' : decision === 'disputed' ? 'INVOICE_DISPUTED' : 'INVOICE_REJECTED';

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'invoice',
        entityId: inv.invoice_number,
        eventType,
        actorUserId: req.user.sub,
        details: { invoiceId: inv.invoice_id, decision, note: req.body?.note || '' },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({ item: { ...inv, status: decision }, blockchainEvent, blockchainError });
  })
);

// Shipments
app.get(
  `${prefix}/shipments`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT s.*,a.farmer_id,a.buyer_id,a.agreed_quantity,a.delivery_date,
              l.crop_name,l.location AS pickup_location,b.address AS destination_location
       FROM shipments s
       JOIN agreements a ON a.agreement_id=s.agreement_id
       LEFT JOIN crop_listings l ON l.listing_id=a.listing_id
       LEFT JOIN users b ON b.user_id=a.buyer_id
       WHERE a.farmer_id=? OR a.buyer_id=? OR s.transporter_id=? OR ?='admin' OR ?='warehouse'
       ORDER BY s.created_at DESC`,
      [req.user.sub, req.user.sub, req.user.sub, req.user.role, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.post(
  `${prefix}/shipments/:id/status`,
  authenticate,
  authorize('transporter', 'warehouse', 'buyer', 'admin'),
  asyncHandler(async (req, res) => {
    const status = String(req.body?.status || '').toLowerCase().replace(/\s+/g, '_');
    const map = { dispatched: 'dispatched', in_transit: 'in_transit', delivered: 'delivered', pending: 'pending' };
    if (!map[status]) throw new HttpError(400, 'Valid shipment status required (dispatched, in_transit, delivered).');
    const rawId = String(req.params.id);
    const numId = Number(rawId.replace(/^SHP-/i, ''));
    const { rows } = await db.query(
      `SELECT s.*, a.buyer_id, a.farmer_id
       FROM shipments s
       JOIN agreements a ON a.agreement_id=s.agreement_id
       WHERE s.shipment_id = ? OR s.tracking_reference = ?`,
      [Number.isFinite(numId) ? numId : -1, rawId]
    );
    const shp = rows[0];
    if (!shp) throw new HttpError(404, 'Shipment not found.');
    const allowed =
      req.user.role === 'admin' ||
      req.user.role === 'warehouse' ||
      (req.user.role === 'transporter' && (!shp.transporter_id || Number(shp.transporter_id) === Number(req.user.sub))) ||
      (req.user.role === 'buyer' && Number(shp.buyer_id) === Number(req.user.sub));
    if (!allowed) throw new HttpError(403, 'You are not assigned to update this shipment.');
    await db.query('UPDATE shipments SET status = ? WHERE shipment_id = ?', [map[status], shp.shipment_id]);
    const eventMap = {
      dispatched: 'SHIPMENT_DISPATCHED',
      in_transit: 'SHIPMENT_IN_TRANSIT',
      delivered: 'SHIPMENT_DELIVERED',
      pending: 'SHIPMENT_UPDATED',
    };

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'shipment',
        entityId: shp.tracking_reference || `SHP-${shp.shipment_id}`,
        eventType: eventMap[map[status]],
        actorUserId: req.user.sub,
        details: { shipmentId: shp.shipment_id, status: map[status] },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({ item: { ...shp, status: map[status] }, blockchainEvent, blockchainError });
  })
);

// Settlements (prototype record & approval attestations only; no funds transferred)
app.get(
  `${prefix}/settlements/obligations`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT o.*,d.name debtor_name,c.name creditor_name,i.invoice_number
       FROM financial_obligations o
       JOIN users d ON d.user_id=o.debtor_id
       JOIN users c ON c.user_id=o.creditor_id
       LEFT JOIN invoices i ON i.invoice_id=o.invoice_id
       WHERE o.debtor_id=? OR o.creditor_id=? OR ? IN ('admin','financier','transporter','warehouse')
       ORDER BY o.created_at DESC`,
      [req.user.sub, req.user.sub, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.get(
  `${prefix}/settlements/batches`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT b.*,u.name creator_name
       FROM settlement_batches b
       JOIN users u ON u.user_id=b.created_by
       WHERE b.created_by=? OR ? IN ('admin','farmer','buyer','financier','transporter','warehouse')
       ORDER BY b.created_at DESC`,
      [req.user.sub, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.post(
  `${prefix}/settlements/batches/:id/approve`,
  authenticate,
  authorize('farmer', 'buyer', 'financier', 'admin'),
  asyncHandler(async (req, res) => {
    const batchId = Number(String(req.params.id).replace(/^SET-/i, ''));
    const { rows } = await db.query('SELECT * FROM settlement_batches WHERE batch_id = ?', [batchId]);
    const batch = rows[0];
    if (!batch) throw new HttpError(404, 'Settlement batch not found.');
    await db.query('UPDATE settlement_batches SET status = ? WHERE batch_id = ?', ['approved', batch.batch_id]);

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'settlement_batch',
        entityId: `SET-${batch.batch_id}`,
        eventType: 'SETTLEMENT_APPROVED',
        actorUserId: req.user.sub,
        details: { batchId: batch.batch_id, totalAmount: batch.total_amount, prototypeRecordOnly: true },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({
      item: { ...batch, status: 'approved' },
      notice: 'Prototype settlement approval recorded. No funds or tokens were transferred.',
      blockchainEvent,
      blockchainError,
    });
  })
);

app.post(
  `${prefix}/settlements/batches/:id/complete`,
  authenticate,
  authorize('admin', 'financier', 'buyer'),
  asyncHandler(async (req, res) => {
    const batchId = Number(String(req.params.id).replace(/^SET-/i, ''));
    const { rows } = await db.query('SELECT * FROM settlement_batches WHERE batch_id = ?', [batchId]);
    const batch = rows[0];
    if (!batch) throw new HttpError(404, 'Settlement batch not found.');
    await db.query('UPDATE settlement_batches SET status = ? WHERE batch_id = ?', ['completed', batch.batch_id]);

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'settlement_batch',
        entityId: `SET-${batch.batch_id}`,
        eventType: 'SETTLEMENT_COMPLETED',
        actorUserId: req.user.sub,
        details: { batchId: batch.batch_id, totalAmount: batch.total_amount, prototypeRecordOnly: true },
      });
    } catch (err) {
      blockchainError = err.message;
    }
    res.json({
      item: { ...batch, status: 'completed' },
      notice: 'Prototype settlement milestone recorded. No funds or tokens were transferred.',
      blockchainEvent,
      blockchainError,
    });
  })
);

// Disputes
app.get(
  `${prefix}/disputes`,
  authenticate,
  asyncHandler(async (req, res) => {
    const { rows } = await db.query(
      `SELECT d.*, u.name AS raised_by_name
       FROM disputes d
       LEFT JOIN users u ON u.user_id = d.raised_by
       WHERE d.raised_by = ? OR ? = 'admin'
       ORDER BY d.created_at DESC`,
      [req.user.sub, req.user.role]
    );
    res.json({ items: rows });
  })
);

app.post(
  `${prefix}/disputes`,
  authenticate,
  asyncHandler(async (req, res) => {
    const entityType = String(req.body?.entityType || 'invoice').trim().slice(0, 50);
    const entityId = String(req.body?.entityId || req.body?.ref || '').trim().slice(0, 100);
    const category = String(req.body?.category || 'Dispute Update').trim().slice(0, 80);
    const description = String(req.body?.description || req.body?.summary || '').trim();
    if (!entityId || !description) throw new HttpError(400, 'entityId and description are required.');

    const code = 'DSP-' + Date.now().toString(36).toUpperCase();
    const ins = await db.query(
      `INSERT INTO disputes(dispute_code, raised_by, entity_type, entity_id, category, description)
       VALUES(?,?,?,?,?,?)`,
      [code, req.user.sub, entityType, entityId, category, description]
    );

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'dispute',
        entityId: code,
        eventType: 'DISPUTE_RAISED',
        actorUserId: req.user.sub,
        details: { disputeCode: code, relatedEntityType: entityType, relatedEntityId: entityId, category },
      });
    } catch (err) {
      blockchainError = err.message;
    }

    res.status(201).json({
      item: { dispute_id: ins.insertId, dispute_code: code, entity_type: entityType, entity_id: entityId, category, description, status: 'open' },
      blockchainEvent,
      blockchainError,
    });
  })
);

app.post(
  `${prefix}/disputes/:id/resolve`,
  authenticate,
  authorize('admin'),
  asyncHandler(async (req, res) => {
    const rawId = String(req.params.id);
    const numId = Number(rawId);
    const { rows } = await db.query(
      'SELECT * FROM disputes WHERE dispute_id = ? OR dispute_code = ?',
      [Number.isFinite(numId) ? numId : -1, rawId]
    );
    const dsp = rows[0];
    if (!dsp) throw new HttpError(404, 'Dispute not found.');
    const resolution = String(req.body?.resolution || 'Resolved by administrator').trim();
    await db.query(`UPDATE disputes SET status = 'resolved', resolution = ?, resolved_by = ?, resolved_at = NOW() WHERE dispute_id = ?`, [
      resolution,
      req.user.sub,
      dsp.dispute_id,
    ]);

    let blockchainEvent = null;
    let blockchainError = null;
    try {
      blockchainEvent = await ledger.recordWorkflowEventAndPersist({
        entityType: 'dispute',
        entityId: dsp.dispute_code,
        eventType: 'DISPUTE_RESOLVED',
        actorUserId: req.user.sub,
        details: { disputeCode: dsp.dispute_code, resolvedBy: req.user.sub },
      });
    } catch (err) {
      blockchainError = err.message;
    }

    res.json({ item: { ...dsp, status: 'resolved', resolution }, blockchainEvent, blockchainError });
  })
);

// Admin directory
app.get(
  `${prefix}/admin/participants`,
  authenticate,
  authorize('admin'),
  asyncHandler(async (_req, res) => {
    const { rows } = await db.query(
      'SELECT user_id,name,email,role,phone,address,created_at FROM users ORDER BY user_id ASC'
    );
    res.json({ items: rows });
  })
);

app.use(prefix, notFound);
app.use(errorHandler);
module.exports = app;
