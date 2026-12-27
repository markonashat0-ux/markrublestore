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

function normalizeEgPhone(raw: string): string {
  const digits = String(raw || '').replace(/[^\d+]/g, '');
  if (!digits) return '+201000000000';
  if (digits.startsWith('+')) return digits;
  if (digits.startsWith('20')) return `+${digits}`;
  if (digits.startsWith('01')) return `+2${digits}`;
  return `+20${digits.replace(/^0+/, '')}`;
}

function parseIntList(raw: string): number[] {
  return String(raw || '')
    .split(',')
    .map((x) => Number(x.trim()))
    .filter((n) => Number.isFinite(n) && n > 0);
}

function safeReturnUrl(raw: string): string {
  const u = String(raw || '').trim();
  if (!u) return '';
  try {
    const parsed = new URL(u);
    if (parsed.protocol === 'https:') return parsed.toString();
    if (parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost')) {
      return parsed.toString();
    }
    return '';
  } catch {
    return '';
  }
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return jsonRes({ error: 'Method not allowed' }, 405);

  try {
    const body = await req.json();
    const orderId = String(body?.orderId ?? '').trim().replace(/^#/, '').toUpperCase();
    const rawCouponInput = String(body?.couponCode ?? '').trim().toUpperCase();
    const methodHint = String(body?.methodHint ?? 'card').toLowerCase();
    const returnUrl = safeReturnUrl(String(body?.returnUrl ?? ''));

    if (!orderId || orderId.length < 4) return jsonRes({ error: 'رقم الطلب غير صالح' }, 400);

    const paymobSecret = Deno.env.get('PAYMOB_SECRET_KEY') || '';
    const paymobPublic = Deno.env.get('PAYMOB_PUBLIC_KEY') || '';
    const generalIntegrationIds = parseIntList(Deno.env.get('PAYMOB_INTEGRATION_IDS') || '');
    const channelSpecificMap: Record<string, number[]> = {
      card: parseIntList(Deno.env.get('PAYMOB_CARD_INTEGRATION_ID') || ''),
      wallet: parseIntList(Deno.env.get('PAYMOB_WALLET_INTEGRATION_ID') || ''),
      instapay: parseIntList(Deno.env.get('PAYMOB_INSTAPAY_INTEGRATION_ID') || ''),
      fawry: parseIntList(Deno.env.get('PAYMOB_FAWRY_INTEGRATION_ID') || ''),
      valu: parseIntList(Deno.env.get('PAYMOB_VALU_INTEGRATION_ID') || ''),
    };
    const channelIds = channelSpecificMap[methodHint]?.length ? channelSpecificMap[methodHint] : [];
    const resolvedIntegrationIds = Array.from(new Set([...channelIds, ...generalIntegrationIds]));

    const kashierMid = Deno.env.get('KASHIER_MID') || '';
    const kashierKey = Deno.env.get('KASHIER_API_KEY') || '';
    const kashierMode = (Deno.env.get('KASHIER_MODE') || 'live').toLowerCase() === 'test' ? 'test' : 'live';

    const hasPaymob = Boolean(paymobSecret && paymobPublic && resolvedIntegrationIds.length > 0);
    const hasKashier = Boolean(kashierMid && kashierKey);

    // Strictly reject if no REAL merchant gateway is configured — zero sandbox/fake mode!
    if (!hasPaymob && !hasKashier) {
      return jsonRes({
        mode: 'unconfigured',
        gatewayConfigured: false,
        error: 'بوابة الدفع الإلكتروني غير مفعّلة بعد بمفاتيح تاجر حقيقية (Paymob أو Kashier) — لم يتم خصم أي مبلغ.',
      }, 503);
    }

    const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
    const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
    const admin = createClient(supabaseUrl, serviceKey);

    const { data: order, error: ordErr } = await admin.from('orders').select('*').eq('id', orderId).maybeSingle();
    if (ordErr || !order) return jsonRes({ error: 'لم يتم العثور على الطلب' }, 404);
    if (order.payment_status === 'paid') return jsonRes({ mode: 'already_paid', orderId: order.id }, 200);

    const prevPd = (order.payment_details && typeof order.payment_details === 'object') ? order.payment_details : {};
    const effectiveCoupon = rawCouponInput || String(prevPd.couponCode || '').trim().toUpperCase();

    const { data: settingsRow } = await admin.from('store_settings').select('payment_config').eq('id', 1).maybeSingle();
    const pc = (settingsRow?.payment_config && typeof settingsRow.payment_config === 'object') ? settingsRow.payment_config : {};
    if (pc.onlineGatewayEnabled === false) {
      return jsonRes({ error: 'الدفع الإلكتروني معطل حالياً من إعدادات المتجر' }, 403);
    }

    const items = Array.isArray(order.items) ? order.items : [];
    const productIds = Array.from(new Set(items.map((it: any) => String(it.productId)).filter(Boolean)));
    if (!productIds.length) return jsonRes({ error: 'الطلب لا يحتوي على منتجات صالحة' }, 400);

    const { data: dbProducts } = await admin.from('products').select('id, name, price, extra_shipping_fee').in('id', productIds);
    const prodMap = new Map<string, any>();
    (dbProducts || []).forEach((p: any) => prodMap.set(p.id, p));

    let subtotal = 0;
    let modelExtraShipping = 0;
    const lineItemsForPaymob: any[] = [];

    for (const it of items) {
      const pid = String(it.productId || '');
      const dbP = prodMap.get(pid);
      if (!dbP) return jsonRes({ error: 'أحد منتجات الطلب غير موجود في قاعدة البيانات' }, 400);
      const qty = Math.max(1, Math.floor(Number(it.qty) || 1));
      const unitPrice = Number(dbP.price);
      subtotal += unitPrice * qty;
      modelExtraShipping += Math.max(0, Number(dbP.extra_shipping_fee || 0)) * qty;
      lineItemsForPaymob.push({
        name: String(dbP.name || 'NAYVEL Item').slice(0, 48),
        amount: Math.round(unitPrice * 100),
        description: `${it.size || ''} ${it.color || ''}`.trim() || 'NAYVEL Casual',
        quantity: qty,
      });
    }

    let discount = 0;
    let freeShipCoupon = false;
    if (effectiveCoupon && COUPONS[effectiveCoupon]) {
      const c = COUPONS[effectiveCoupon];
      if (c.type === 'percent') discount = Math.round((subtotal * c.value) / 100);
      else if (c.type === 'freeship') freeShipCoupon = true;
    }

    const totalAfterDiscount = Math.max(0, subtotal - discount);
    const onlineDiscPct = Math.max(0, Math.min(30, Number(pc.onlineDiscountPercent ?? 0)));
    const onlineDisc = Math.round((totalAfterDiscount * onlineDiscPct) / 100);
    const afterOnlineDisc = Math.max(0, totalAfterDiscount - onlineDisc);

    const freeThreshold = Number(pc.freeShippingThreshold ?? 1500);
    const govFees = (pc.governorateFees && typeof pc.governorateFees === 'object') ? pc.governorateFees : DEFAULT_GOV_FEES;
    const baseGovFee = Number(govFees[order.governorate] ?? 70);
    const shipKey = String(prevPd.shippingKey || '');
    const shipMethod = String(order.shipping_method || '');

    let computedShipFee = 0;
    if (shipKey === 'pickup' || (!shipKey && shipMethod.includes('استلام'))) {
      computedShipFee = 0;
    } else if (shipKey === 'express' || (!shipKey && (shipMethod.includes('VIP') || shipMethod.includes('سريع')))) {
      const expressExtra = Math.max(0, Number(pc.expressShippingFee ?? 45));
      computedShipFee = (freeShipCoupon || afterOnlineDisc >= freeThreshold ? 0 : baseGovFee) + expressExtra + modelExtraShipping;
    } else {
      computedShipFee = (freeShipCoupon || afterOnlineDisc >= freeThreshold ? 0 : baseGovFee) + modelExtraShipping;
    }

    const verifiedTotal = Math.max(1, afterOnlineDisc + computedShipFee);

    await admin.from('orders').update({
      total: verifiedTotal,
      shipping_fee: computedShipFee,
      cod_fee: 0,
      payment_status: 'pending',
      payment_details: { ...prevPd, couponCode: effectiveCoupon, onlineChannelHint: methodHint },
    }).eq('id', order.id);

    const preferredProvider = String(pc.onlineGatewayProvider || 'paymob');

    if ((preferredProvider === 'paymob' && hasPaymob) || (!hasKashier && hasPaymob)) {
      const nameParts = String(order.customer_name || 'NAYVEL Customer').trim().split(/\s+/);
      const firstName = nameParts[0] || 'NAYVEL';
      const lastName = nameParts.slice(1).join(' ') || 'Customer';
      const webhookUrl = `${supabaseUrl}/functions/v1/payment-webhook?provider=paymob`;

      const pmRes = await fetch('https://accept.paymob.com/v1/intention/', {
        method: 'POST',
        headers: { Authorization: `Token ${paymobSecret}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          amount: Math.round(verifiedTotal * 100),
          currency: 'EGP',
          payment_methods: resolvedIntegrationIds,
          items: lineItemsForPaymob,
          billing_data: {
            apartment: 'NA',
            first_name: firstName,
            last_name: lastName,
            street: String(order.address || 'Cairo'),
            building: 'NA',
            phone_number: normalizeEgPhone(order.phone),
            city: String(order.governorate || 'Cairo'),
            country: 'EG',
            email: String(prevPd.email || 'orders@nayvel-wear.com'),
            floor: 'NA',
            state: String(order.governorate || 'Cairo'),
          },
          special_reference: order.id,
          notification_url: webhookUrl,
          redirection_url: returnUrl || undefined,
        }),
      });
      const pmData = await pmRes.json();
      if (!pmRes.ok || !pmData?.client_secret) {
        return jsonRes({ error: pmData?.detail || 'تعذر إنشاء جلسة الدفع في Paymob' }, 502);
      }

      const checkoutUrl = `https://accept.paymob.com/unifiedcheckout/?publicKey=${encodeURIComponent(paymobPublic)}&clientSecret=${encodeURIComponent(pmData.client_secret)}`;
      await admin.from('orders').update({ gateway_provider: 'paymob', gateway_order_id: String(pmData.id || order.id) }).eq('id', order.id);

      return jsonRes({ mode: 'redirect', provider: 'paymob', gatewayConfigured: true, checkoutUrl, orderId: order.id, amount: verifiedTotal }, 200);
    }

    if (hasKashier) {
      const amountStr = verifiedTotal.toFixed(2);
      const pathStr = `/?payment=${kashierMid}.${order.id}.${amountStr}.EGP`;
      const hash = await hmacSha256Hex(kashierKey, pathStr);
      const webhookUrl = `${supabaseUrl}/functions/v1/payment-webhook?provider=kashier`;
      const kashierAllowedMap: Record<string, string> = {
        card: 'card,apple_pay,bank_installments',
        wallet: 'wallet,card',
        instapay: 'instapay,wallet,card',
        fawry: 'fawry,card',
        valu: 'bank_installments,valu,card',
      };
      const params = new URLSearchParams({
        merchantId: kashierMid,
        orderId: order.id,
        amount: amountStr,
        currency: 'EGP',
        hash,
        mode: kashierMode,
        serverWebhook: webhookUrl,
        allowedMethods: kashierAllowedMap[methodHint] || 'card,wallet,bank_installments,fawry,instapay',
      });
      if (returnUrl) params.set('merchantRedirect', returnUrl);
      const checkoutUrl = `https://checkout.kashier.io/?${params.toString()}`;
      await admin.from('orders').update({ gateway_provider: 'kashier', gateway_order_id: order.id }).eq('id', order.id);

      return jsonRes({ mode: 'redirect', provider: 'kashier', gatewayConfigured: true, checkoutUrl, orderId: order.id, amount: verifiedTotal }, 200);
    }

    return jsonRes({ mode: 'unconfigured', gatewayConfigured: false, error: 'بوابة الدفع الإلكتروني غير مفعّلة بعد' }, 503);
  } catch (err) {
    return jsonRes({ error: String((err as Error)?.message || 'خطأ في إنشاء جلسة الدفع') }, 400);
  }
});
