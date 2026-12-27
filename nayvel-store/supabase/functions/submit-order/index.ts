import { createClient } from 'npm:@supabase/supabase-js@2.49.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

const COUPONS: Record<string, { type: 'percent' | 'freeship'; value: number }> = {
  NAYVEL10: { type: 'percent', value: 10 },
  VIP15: { type: 'percent', value: 15 },
  FREESHIP: { type: 'freeship', value: 0 },
};

const DEFAULT_GOV_FEES: Record<string, number> = {
  'القاهرة': 55,
  'الجيزة': 55,
  'القليوبية والعبور': 60,
  'الإسكندرية': 70,
  'الشرقية والدلتا': 75,
  'بورسعيد والإسماعيلية والسويس': 75,
  'البحر الأحمر وشرم الشيخ': 95,
  'محافظات الصعيد': 90,
};

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

function genOrderId(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const num = ((bytes[0] << 16) | (bytes[1] << 8) | bytes[2]) % 900000 + 100000;
  return `NVL-${num}`;
}

function normalizePhone(raw: string): string {
  const digits = String(raw || '').replace(/[^\d]/g, '');
  if (digits.startsWith('20') && digits.length === 12) return '0' + digits.slice(2);
  return digits;
}

function hasLiveGateway(): boolean {
  const paymobSecret = Deno.env.get('PAYMOB_SECRET_KEY') || '';
  const paymobPublic = Deno.env.get('PAYMOB_PUBLIC_KEY') || '';
  const hasPaymobInteg = Boolean(
    Deno.env.get('PAYMOB_INTEGRATION_IDS') ||
    Deno.env.get('PAYMOB_CARD_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_WALLET_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_INSTAPAY_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_FAWRY_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_VALU_INTEGRATION_ID')
  );
  const kashierMid = Deno.env.get('KASHIER_MID') || '';
  const kashierKey = Deno.env.get('KASHIER_API_KEY') || '';
  return Boolean((paymobSecret && paymobPublic && hasPaymobInteg) || (kashierMid && kashierKey));
}

function isPlaceholderPhone(val: string): boolean {
  const d = String(val || '').replace(/[^\d]/g, '');
  return !d || d.length < 10 || d === '01000000000' || d === '201000000000' || /^0+$/.test(d);
}

function isPlaceholderHandle(val: string): boolean {
  const v = String(val || '').trim().toLowerCase();
  return !v || v === 'nayvel@instapay' || v === 'nayvel.store@instapay' || v.includes('example');
}

const ALL_PAYMENT_METHODS = ['cod', 'card_on_delivery', 'manual_vodafone', 'manual_instapay', 'online_gateway'];

const METHOD_LABELS_AR: Record<string, string> = {
  cod: 'الدفع عند الاستلام (كاش)',
  card_on_delivery: 'الدفع بالبطاقة عند الاستلام (POS)',
  manual_vodafone: 'تحويل فودافون كاش مباشر',
  manual_instapay: 'تحويل InstaPay مباشر',
  online_gateway: 'دفع إلكتروني (بوابة مؤمّنة)',
};

function getProductAllowedMethods(dbP: any): string[] {
  if (Array.isArray(dbP?.allowed_payment_methods) && dbP.allowed_payment_methods.length > 0) {
    const clean = dbP.allowed_payment_methods
      .map((x: unknown) => String(x || '').trim())
      .filter((x: string) => ALL_PAYMENT_METHODS.includes(x));
    if (clean.length > 0) return clean;
  }
  return dbP?.allow_cod === false
    ? ['manual_vodafone', 'manual_instapay', 'online_gateway']
    : [...ALL_PAYMENT_METHODS];
}

function hasValidMagicBytes(bytes: Uint8Array, mime: string): boolean {
  if (bytes.length < 16) return false;
  if (mime === 'image/jpeg') {
    return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  }
  if (mime === 'image/png') {
    return (
      bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
      bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a
    );
  }
  if (mime === 'image/webp') {
    return (
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50
    );
  }
  return false;
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function decodeReceiptDataUrl(dataUrl: string): { bytes: Uint8Array; mime: string; ext: string; base64: string } | null {
  const m = String(dataUrl || '').match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return null;
  const mime = m[1];
  const base64 = m[2];
  const ext = mime === 'image/png' ? 'png' : mime === 'image/webp' ? 'webp' : 'jpg';
  const bin = atob(base64);
  if (bin.length > 2 * 1024 * 1024) {
    throw new Error('حجم صورة الإيصال يتجاوز 2 ميجابايت');
  }
  if (bin.length < 4096) {
    throw new Error('صورة الإيصال صغيرة جداً أو غير واضحة — يرجى رفع لقطة شاشة كاملة للإيصال');
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  if (!hasValidMagicBytes(bytes, mime)) {
    throw new Error('الملف المرفوع ليس صورة صالحة (JPG / PNG / WebP)');
  }
  return { bytes, mime, ext, base64 };
}

function normalizeRecipientCompare(raw: string, method: string): string {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  if (method === 'manual_vodafone') {
    const d = s.replace(/[^\d]/g, '');
    if (d.startsWith('20') && d.length === 12) return '0' + d.slice(2);
    return d;
  }
  return s.replace(/\s+/g, '');
}

async function analyzeReceiptWithGemini(opts: {
  base64: string;
  mime: string;
  method: string;
  expectedRecipient: string;
  expectedAmount: number;
}): Promise<{
  isReceipt: boolean;
  detectedProvider: string;
  detectedAmount: number | null;
  detectedRecipient: string;
  detectedSender: string;
  detectedRef: string;
  detectedDatetime: string;
  recipientMatch: boolean | null;
  amountMatch: boolean | null;
  status: 'ai_matched' | 'ai_mismatch' | 'ai_partial';
  summary: string;
} | null> {
  const apiKey = Deno.env.get('GEMINI_API_KEY') || '';
  if (!apiKey) return null;
  const model = Deno.env.get('GEMINI_MODEL') || 'gemini-3.6-flash';
  const expectedLabel = opts.method === 'manual_vodafone' ? 'Vodafone Cash (محفظة إلكترونية)' : 'InstaPay (تحويل فوري)';

  const prompt = [
    'You are a strict Egyptian payment receipt inspector for an online fashion store.',
    `Expected method: ${expectedLabel}`,
    `Expected recipient: ${opts.expectedRecipient}`,
    `Expected amount (EGP): ${opts.expectedAmount}`,
    'Inspect the image carefully. Read Arabic and English text.',
    'Decide if this image is a genuine-looking mobile payment / wallet SMS / InstaPay / bank transfer receipt screenshot (NOT a random photo, selfie, meme, blank image, or product photo).',
    'Extract amount in EGP as a number, recipient phone/IPA handle, sender phone/handle, transaction reference ID, and date/time if visible.',
    'Keep summary_ar concise in Egyptian Arabic (max 1 sentence).',
  ].join('\n');

  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': apiKey },
    signal: AbortSignal.timeout(12000),
    body: JSON.stringify({
      contents: [{
        parts: [
          { text: prompt },
          { inline_data: { mime_type: opts.mime, data: opts.base64 } },
        ],
      }],
      generationConfig: {
        temperature: 0,
        responseMimeType: 'application/json',
        responseSchema: {
          type: 'OBJECT',
          properties: {
            is_payment_receipt: { type: 'BOOLEAN' },
            detected_provider: { type: 'STRING' },
            detected_amount: { type: 'NUMBER', nullable: true },
            detected_recipient: { type: 'STRING', nullable: true },
            detected_sender: { type: 'STRING', nullable: true },
            detected_ref: { type: 'STRING', nullable: true },
            detected_datetime: { type: 'STRING', nullable: true },
            summary_ar: { type: 'STRING' },
          },
          required: ['is_payment_receipt', 'detected_provider', 'summary_ar'],
        },
      },
    }),
  });

  if (!res.ok) return null;
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
  if (!text) return null;
  const parsed = JSON.parse(text);

  const isReceipt = Boolean(parsed.is_payment_receipt);
  const detectedAmount = parsed.detected_amount != null && Number.isFinite(Number(parsed.detected_amount))
    ? Number(parsed.detected_amount)
    : null;
  const detectedRecipient = String(parsed.detected_recipient || '').trim().slice(0, 100);
  const detectedSender = String(parsed.detected_sender || '').trim().slice(0, 100);
  const detectedRef = String(parsed.detected_ref || '').trim().slice(0, 80);
  const detectedDatetime = String(parsed.detected_datetime || '').trim().slice(0, 80);
  const detectedProvider = String(parsed.detected_provider || 'unknown').trim().slice(0, 40);

  const normExp = normalizeRecipientCompare(opts.expectedRecipient, opts.method);
  const normDet = normalizeRecipientCompare(detectedRecipient, opts.method);
  const recipientMatch = normDet && normExp
    ? (opts.method === 'manual_vodafone'
      ? normDet.endsWith(normExp.slice(-10)) || normExp.endsWith(normDet.slice(-10))
      : normDet === normExp || normDet.includes(normExp) || normExp.includes(normDet))
    : null;
  const amountMatch = detectedAmount != null
    ? Math.abs(detectedAmount - opts.expectedAmount) <= 1
    : null;

  let status: 'ai_matched' | 'ai_mismatch' | 'ai_partial' = 'ai_partial';
  if (recipientMatch === false || amountMatch === false) status = 'ai_mismatch';
  else if (recipientMatch === true && amountMatch === true) status = 'ai_matched';

  return {
    isReceipt,
    detectedProvider,
    detectedAmount,
    detectedRecipient,
    detectedSender,
    detectedRef,
    detectedDatetime,
    recipientMatch,
    amountMatch,
    status,
    summary: String(parsed.summary_ar || '').trim().slice(0, 200),
  };
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return jsonRes({ error: 'Method not allowed' }, 405);

  try {
    const body = await req.json();
    const customer = body?.customer || {};
    const customerName = String(customer.name || '').trim();
    const phone = normalizePhone(customer.phone || '');
    const email = String(customer.email || '').trim().slice(0, 120);
    const governorate = String(customer.governorate || '').trim() || 'القاهرة';
    const address = String(customer.address || '').trim();
    const shippingKey = String(body?.shippingKey || 'standard');
    const paymentMethod = String(body?.paymentMethod || 'cod');
    const onlineChannelHint = String(body?.onlineChannelHint || 'card').toLowerCase();
    const couponCode = String(body?.couponCode || '').trim().toUpperCase();
    const transferSender = String(body?.transferSender || '').trim().slice(0, 80);
    const transferRef = String(body?.transferRef || '').trim().slice(0, 80);
    const receiptDataUrl = String(body?.receiptDataUrl || '');
    const rawOcr = (body?.ocrReport && typeof body.ocrReport === 'object') ? body.ocrReport : null;
    const rawItems = Array.isArray(body?.items) ? body.items : [];

    if (customerName.length < 2) return jsonRes({ error: 'يرجى إدخال الاسم بالكامل' }, 400);
    if (!/^01[0125][0-9]{8}$/.test(phone)) return jsonRes({ error: 'يرجى إدخال رقم موبايل مصري صحيح (مثال: 010XXXXXXXX)' }, 400);
    if (shippingKey !== 'pickup' && address.length < 4) return jsonRes({ error: 'يرجى إدخال العنوان بالتفصيل' }, 400);
    if (!rawItems.length || rawItems.length > 30) return jsonRes({ error: 'السلة فارغة أو عدد العناصر غير صالح' }, 400);

    const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
    const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
    const admin = createClient(supabaseUrl, serviceKey);

    const { data: settingsRow } = await admin.from('store_settings').select('payment_config').eq('id', 1).maybeSingle();
    const pc = (settingsRow?.payment_config && typeof settingsRow.payment_config === 'object') ? settingsRow.payment_config : {};

    const productIds = Array.from(new Set(rawItems.map((it: any) => String(it?.productId || '').trim()).filter(Boolean)));
    if (!productIds.length) return jsonRes({ error: 'بيانات المنتجات غير صالحة' }, 400);

    const { data: dbProducts, error: prodErr } = await admin
      .from('products')
      .select('id, sku, name, price, stock, allow_cod, allowed_payment_methods, cod_fee_override, extra_shipping_fee, image, colors')
      .in('id', productIds);

    if (prodErr) return jsonRes({ error: 'تعذر التحقق من المنتجات' }, 500);
    const prodMap = new Map<string, any>();
    (dbProducts || []).forEach((p: any) => prodMap.set(p.id, p));

    let subtotal = 0;
    let modelExtraShipping = 0;
    let codBlocked = false;
    const blockedByProduct: string[] = [];
    const verifiedItems: any[] = [];
    const perProductQty: Record<string, number> = {};

    for (const it of rawItems) {
      const pid = String(it?.productId || '').trim();
      const qty = Math.floor(Number(it?.qty || 0));
      if (!pid || qty < 1 || qty > 20) return jsonRes({ error: 'كمية غير صالحة في السلة' }, 400);
      const dbP = prodMap.get(pid);
      if (!dbP) return jsonRes({ error: 'أحد المنتجات في السلة لم يعد متاحاً' }, 400);

      perProductQty[pid] = (perProductQty[pid] || 0) + qty;
      if (Number(dbP.stock || 0) < perProductQty[pid]) {
        return jsonRes({ error: `الكمية المطلوبة غير متوفرة حالياً من "${dbP.name}"` }, 409);
      }
      const allowedList = getProductAllowedMethods(dbP);
      if (!allowedList.includes('cod') && !allowedList.includes('card_on_delivery')) codBlocked = true;
      if (!allowedList.includes(paymentMethod)) blockedByProduct.push(String(dbP.name || pid));

      const unitPrice = Number(dbP.price);
      subtotal += unitPrice * qty;
      modelExtraShipping += Math.max(0, Number(dbP.extra_shipping_fee || 0)) * qty;

      verifiedItems.push({
        productId: dbP.id,
        sku: dbP.sku,
        name: dbP.name,
        title: dbP.name,
        color: String(it?.color || 'أساسي').slice(0, 40),
        size: String(it?.size || 'M').slice(0, 12),
        qty,
        price: unitPrice,
        image: String(it?.image || dbP.image || ''),
      });
    }

    // Validate payment method strictly — zero fake/placeholder paths!
    const validMethods = ALL_PAYMENT_METHODS;
    if (!validMethods.includes(paymentMethod)) return jsonRes({ error: 'وسيلة الدفع غير مدعومة' }, 400);
    if (blockedByProduct.length > 0) {
      return jsonRes({
        error: `وسيلة «${METHOD_LABELS_AR[paymentMethod] || paymentMethod}» غير متاحة للموديل "${blockedByProduct[0]}" — يرجى اختيار طريقة دفع أخرى.`,
      }, 400);
    }

    if (paymentMethod === 'cod') {
      if (pc.codEnabled === false) return jsonRes({ error: 'الدفع عند الاستلام معطل حالياً' }, 400);
      if (codBlocked) return jsonRes({ error: 'السلة تحتوي على إصدار محدود يتطلب الدفع المسبق' }, 400);
    }
    if (paymentMethod === 'card_on_delivery') {
      if (pc.cardOnDeliveryEnabled === false) return jsonRes({ error: 'الدفع بالبطاقة عند الاستلام معطل حالياً' }, 400);
      if (codBlocked) return jsonRes({ error: 'السلة تحتوي على إصدار محدود يتطلب الدفع المسبق' }, 400);
    }
    if (paymentMethod === 'manual_vodafone') {
      if (pc.manualTransferEnabled !== true || isPlaceholderPhone(String(pc.vodafoneCashNumber || ''))) {
        return jsonRes({ error: 'التحويل المباشر عبر فودافون كاش غير مفعّل بعد من قِبل المتجر' }, 400);
      }
      if (!receiptDataUrl && transferRef.length < 4 && transferSender.length < 8) {
        return jsonRes({ error: 'يرجى إرفاق صورة إيصال التحويل أو إدخال رقم المحفظة المحوّل منها' }, 400);
      }
    }
    if (paymentMethod === 'manual_instapay') {
      if (pc.manualTransferEnabled !== true || isPlaceholderHandle(String(pc.instapayHandle || ''))) {
        return jsonRes({ error: 'التحويل المباشر عبر InstaPay غير مفعّل بعد من قِبل المتجر' }, 400);
      }
      if (!receiptDataUrl && transferRef.length < 4 && transferSender.length < 3) {
        return jsonRes({ error: 'يرجى إرفاق صورة إيصال التحويل أو إدخال رقم المرجع / اسم الحساب المحوّل منه' }, 400);
      }
    }
    if (paymentMethod === 'online_gateway') {
      if (pc.onlineGatewayEnabled === false || !hasLiveGateway()) {
        return jsonRes({
          error: 'بوابة الدفع الإلكتروني بالبطاقة/المحفظة غير مفعّلة بعد بمفاتيح تاجر حقيقية — لم يتم إنشاء طلب أو خصم أي مبلغ.',
          gatewayConfigured: false,
        }, 503);
      }
    }

    // Server-side totals calculation
    let discount = 0;
    let freeShipCoupon = false;
    let appliedCoupon = '';
    if (couponCode && COUPONS[couponCode]) {
      appliedCoupon = couponCode;
      if (COUPONS[couponCode].type === 'percent') {
        discount = Math.round((subtotal * COUPONS[couponCode].value) / 100);
      } else if (COUPONS[couponCode].type === 'freeship') {
        freeShipCoupon = true;
      }
    }

    const totalAfterDiscount = Math.max(0, subtotal - discount);
    const isOnline = paymentMethod === 'online_gateway';
    const isPrepaid = isOnline || paymentMethod === 'manual_vodafone' || paymentMethod === 'manual_instapay';
    const onlineDiscPct = isPrepaid ? Math.max(0, Math.min(30, Number(pc.onlineDiscountPercent ?? 0))) : 0;
    const onlineDisc = Math.round((totalAfterDiscount * onlineDiscPct) / 100);
    const afterOnlineDisc = Math.max(0, totalAfterDiscount - onlineDisc);

    const freeThreshold = Number(pc.freeShippingThreshold ?? 1500);
    const govFees = (pc.governorateFees && typeof pc.governorateFees === 'object') ? pc.governorateFees : DEFAULT_GOV_FEES;
    const baseGovFee = Number(govFees[governorate] ?? 70);

    let shippingMethod = 'توصيل قياسي';
    let shippingFee = 0;
    if (shippingKey === 'pickup' && pc.pickupEnabled !== false) {
      shippingMethod = String(pc.pickupLabel || 'استلام من المعرض');
      shippingFee = 0;
    } else if (shippingKey === 'express' && pc.expressShippingEnabled !== false) {
      shippingMethod = String(pc.expressShippingLabel || 'توصيل سريع VIP');
      const expressExtra = Math.max(0, Number(pc.expressShippingFee ?? 45));
      const basePortion = freeShipCoupon || afterOnlineDisc >= freeThreshold ? 0 : baseGovFee;
      shippingFee = basePortion + expressExtra + modelExtraShipping;
    } else {
      const basePortion = freeShipCoupon || afterOnlineDisc >= freeThreshold ? 0 : baseGovFee;
      shippingFee = basePortion + modelExtraShipping;
    }

    let codFee = 0;
    if (paymentMethod === 'cod' || paymentMethod === 'card_on_delivery') {
      const globalFee = paymentMethod === 'card_on_delivery'
        ? Math.max(0, Number(pc.cardCodFee ?? pc.codFee ?? 35))
        : Math.max(0, Number(pc.codFee ?? 35));
      codFee = Math.max(
        ...(dbProducts || []).map((p: any) => (p.cod_fee_override != null ? Math.max(0, Number(p.cod_fee_override)) : globalFee))
      );
    }

    const verifiedTotal = Math.max(1, afterOnlineDisc + shippingFee + codFee);
    const orderId = genOrderId();

    // Optional private receipt upload + integrity check + duplicate blocker + optional Gemini Vision check
    let receiptPath = '';
    let receiptHash = '';
    let receiptCheck: Record<string, unknown> | null = null;
    if ((paymentMethod === 'manual_vodafone' || paymentMethod === 'manual_instapay') && receiptDataUrl) {
      const decoded = decodeReceiptDataUrl(receiptDataUrl);
      if (!decoded) return jsonRes({ error: 'صيغة صورة الإيصال غير مدعومة (JPG / PNG / WebP فقط)' }, 400);

      receiptHash = await sha256Hex(decoded.bytes);
      const { data: dupRows } = await admin
        .from('orders')
        .select('id, status, payment_status')
        .filter('payment_details->>receiptHash', 'eq', receiptHash)
        .neq('status', 'ملغي')
        .neq('payment_status', 'failed')
        .limit(1);

      if (dupRows && dupRows.length > 0) {
        return jsonRes({
          error: `تم استخدام صورة الإيصال هذه من قبل في طلب سابق (${dupRows[0].id}) — يرجى رفع إيصال التحويل الجديد الخاص بطلبكِ.`,
        }, 400);
      }

      let refDuplicateOf = '';
      if (transferRef.length >= 6 && transferRef !== transferSender) {
        const { data: refDups } = await admin
          .from('orders')
          .select('id')
          .eq('gateway_tx_id', transferRef)
          .neq('status', 'ملغي')
          .neq('payment_status', 'failed')
          .limit(1);
        if (refDups && refDups.length > 0) refDuplicateOf = String(refDups[0].id || '');
      }

      const expectedRecipient = paymentMethod === 'manual_vodafone'
        ? String(pc.vodafoneCashNumber || '')
        : String(pc.instapayHandle || '');

      let aiResult = null;
      try {
        aiResult = await analyzeReceiptWithGemini({
          base64: decoded.base64,
          mime: decoded.mime,
          method: paymentMethod,
          expectedRecipient,
          expectedAmount: verifiedTotal,
        });
      } catch {
        aiResult = null;
      }

      if (aiResult && !aiResult.isReceipt) {
        return jsonRes({
          error: 'الصورة المرفوعة لا تبدو كإيصال تحويل — يرجى رفع لقطة شاشة واضحة لرسالة فودافون كاش أو إيصال InstaPay.',
        }, 400);
      }

      const ocrSafe = rawOcr ? {
        isReceipt: rawOcr.isReceipt === true ? true : rawOcr.isReceipt === false ? false : null,
        detectedProvider: String(rawOcr.detectedProvider || '').trim().slice(0, 40),
        detectedAmount: (rawOcr.detectedAmount != null && Number.isFinite(Number(rawOcr.detectedAmount))) ? Number(rawOcr.detectedAmount) : null,
        detectedRecipient: String(rawOcr.detectedRecipient || '').trim().slice(0, 100),
        matchedKeywords: Array.isArray(rawOcr.matchedKeywords) ? rawOcr.matchedKeywords.map((x: unknown) => String(x || '').slice(0, 30)).slice(0, 10) : [],
        snippet: String(rawOcr.snippet || '').trim().slice(0, 220),
        ocrFailed: Boolean(rawOcr.ocrFailed),
      } : null;

      let ocrStatus: 'ocr_matched' | 'ocr_mismatch' | 'ocr_partial' | 'manual_only' = 'manual_only';
      let ocrRecipientMatch: boolean | null = null;
      let ocrAmountMatch: boolean | null = null;
      let ocrSummary = 'تم التحقق من سلامة الصورة وعدم تكرارها — راجع إشعار محفظتك/حسابك قبل تأكيد الطلب.';

      if (!aiResult && ocrSafe && !ocrSafe.ocrFailed) {
        const normExp = normalizeRecipientCompare(expectedRecipient, paymentMethod);
        const normDet = normalizeRecipientCompare(ocrSafe.detectedRecipient, paymentMethod);
        ocrRecipientMatch = normDet && normExp
          ? (paymentMethod === 'manual_vodafone'
            ? normDet.endsWith(normExp.slice(-10)) || normExp.endsWith(normDet.slice(-10))
            : normDet === normExp || normDet.includes(normExp) || normExp.includes(normDet))
          : (ocrSafe.snippet && normExp && normalizeRecipientCompare(ocrSafe.snippet, paymentMethod).includes(normExp.slice(-10)) ? true : null);
        ocrAmountMatch = ocrSafe.detectedAmount != null
          ? Math.abs(ocrSafe.detectedAmount - verifiedTotal) <= 1
          : null;
        if (ocrSafe.isReceipt === false) {
          ocrStatus = 'ocr_mismatch';
          ocrSummary = 'تحذير: فحص النص (OCR) لم يجد كلمات إيصال تحويل واضحة في الصورة.';
        } else if (ocrRecipientMatch === false || ocrAmountMatch === false) {
          ocrStatus = 'ocr_mismatch';
          ocrSummary = 'تحذير: تم العثور على مبلغ أو رقم مختلف عن بيانات المتجر/الطلب — راجع الصورة بعناية.';
        } else if (ocrSafe.isReceipt === true && ocrRecipientMatch === true && ocrAmountMatch === true) {
          ocrStatus = 'ocr_matched';
          ocrSummary = 'نتيجة مساعدة (OCR): الصورة تبدو إيصال تحويل مطابق مبدئياً للمبلغ والرقم — طابق مع إشعار موبايلك.';
        } else if (ocrSafe.isReceipt === true) {
          ocrStatus = 'ocr_partial';
          ocrSummary = 'نتيجة مساعدة (OCR): تم رصد كلمات إيصال تحويل — طابق المبلغ والرقم مع إشعار موبايلك.';
        }
      }

      receiptCheck = aiResult ? {
        mode: 'ai_vision',
        status: refDuplicateOf ? 'ai_mismatch' : aiResult.status,
        sha256: receiptHash,
        bytes: decoded.bytes.length,
        mime: decoded.mime,
        refDuplicateOf,
        expectedRecipient,
        expectedAmount: verifiedTotal,
        detectedProvider: aiResult.detectedProvider,
        detectedAmount: aiResult.detectedAmount,
        detectedRecipient: aiResult.detectedRecipient,
        detectedSender: aiResult.detectedSender,
        detectedRef: aiResult.detectedRef,
        detectedDatetime: aiResult.detectedDatetime,
        recipientMatch: aiResult.recipientMatch,
        amountMatch: aiResult.amountMatch,
        summary: refDuplicateOf
          ? `تحذير: رقم المرجع مكرر مع طلب ${refDuplicateOf}. ${aiResult.summary}`
          : aiResult.summary,
        checkedAt: new Date().toISOString(),
      } : {
        mode: (ocrSafe && !ocrSafe.ocrFailed) ? 'client_ocr' : 'integrity_only',
        status: refDuplicateOf ? 'ai_mismatch' : ocrStatus,
        sha256: receiptHash,
        bytes: decoded.bytes.length,
        mime: decoded.mime,
        refDuplicateOf,
        expectedRecipient,
        expectedAmount: verifiedTotal,
        detectedProvider: ocrSafe?.detectedProvider || '',
        detectedAmount: ocrSafe?.detectedAmount ?? null,
        detectedRecipient: ocrSafe?.detectedRecipient || '',
        matchedKeywords: ocrSafe?.matchedKeywords || [],
        recipientMatch: ocrRecipientMatch,
        amountMatch: ocrAmountMatch,
        summary: refDuplicateOf
          ? `تحذير: رقم المرجع مكرر مع طلب ${refDuplicateOf} — ${ocrSummary}`
          : ocrSummary,
        checkedAt: new Date().toISOString(),
      };

      receiptPath = `${orderId}-${Date.now()}.${decoded.ext}`;
      const { error: upErr } = await admin.storage
        .from('payment-receipts')
        .upload(receiptPath, decoded.bytes, { contentType: decoded.mime, upsert: false });
      if (upErr) return jsonRes({ error: 'تعذر حفظ صورة الإيصال، يرجى المحاولة مرة أخرى' }, 500);
    }

    const methodLabels = METHOD_LABELS_AR;
    const statusMap: Record<string, string> = {
      cod: 'cod_due',
      card_on_delivery: 'cod_due',
      manual_vodafone: 'pending_verification',
      manual_instapay: 'pending_verification',
      online_gateway: 'pending',
    };
    const payStatusLabelMap: Record<string, string> = {
      cod: codFee > 0 ? `دفع عند الاستلام (+${codFee} ج.م رسوم تحصيل)` : 'دفع عند الاستلام بعد المعاينة',
      card_on_delivery: codFee > 0 ? `بطاقة مع المندوب (+${codFee} ج.م)` : 'بطاقة مع المندوب بعد المعاينة',
      manual_vodafone: 'بانتظار مراجعة تحويل فودافون كاش من الإدارة',
      manual_instapay: 'بانتظار مراجعة تحويل InstaPay من الإدارة',
      online_gateway: 'بانتظار تأكيد بوابة الدفع الإلكتروني',
    };

    const { error: insErr } = await admin.from('orders').insert({
      id: orderId,
      customer_name: customerName,
      phone,
      governorate,
      payment_method: methodLabels[paymentMethod],
      address: shippingKey === 'pickup' ? 'استلام من المعرض' : address,
      items: verifiedItems,
      total: verifiedTotal,
      status: 'جديد',
      payment_status: statusMap[paymentMethod],
      gateway_provider: paymentMethod === 'online_gateway' ? '' : paymentMethod,
      gateway_order_id: '',
      gateway_tx_id: transferRef || '',
      shipping_method: shippingMethod,
      shipping_fee: shippingFee,
      cod_fee: codFee,
      payment_details: {
        email,
        methodKey: paymentMethod,
        onlineChannelHint: isOnline ? onlineChannelHint : '',
        shippingKey,
        couponCode: appliedCoupon,
        subtotal,
        discount,
        onlineDisc,
        transferSender,
        transferRef,
        receiptPath,
        receiptHash,
        receiptCheck,
        paymentStatus: payStatusLabelMap[paymentMethod],
      },
    });

    if (insErr) {
      if (receiptPath) await admin.storage.from('payment-receipts').remove([receiptPath]);
      return jsonRes({ error: 'تعذر تسجيل الطلب حالياً، يرجى المحاولة مرة أخرى' }, 500);
    }

    return jsonRes({
      order: {
        id: orderId,
        customerFirstName: customerName.split(' ')[0],
        governorate,
        paymentMethod: methodLabels[paymentMethod],
        paymentState: statusMap[paymentMethod],
        paymentStatus: payStatusLabelMap[paymentMethod],
        shippingMethod,
        shippingFee,
        codFee,
        subtotal,
        discount,
        onlineDisc,
        total: verifiedTotal,
        items: verifiedItems,
      },
    }, 201);
  } catch (err) {
    return jsonRes({ error: String((err as Error)?.message || 'طلب غير صالح') }, 400);
  }
});
