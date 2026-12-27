import { createClient } from 'npm:@supabase/supabase-js@2.49.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type, x-kashier-signature',
};

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

async function hmacHex(algo: 'SHA-256' | 'SHA-512', secret: string, msg: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: algo }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a: string, b: string): boolean {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i += 1) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

function paymobConcatString(obj: any): string {
  return [
    obj.amount_cents,
    obj.created_at,
    obj.currency,
    obj.error_occured,
    obj.has_parent_transaction,
    obj.id,
    obj.integration_id,
    obj.is_3d_secure,
    obj.is_auth,
    obj.is_capture,
    obj.is_refunded,
    obj.is_standalone_payment,
    obj.is_voided,
    obj.order?.id,
    obj.owner,
    obj.pending,
    obj.source_data?.pan,
    obj.source_data?.sub_type,
    obj.source_data?.type,
    obj.success,
  ].map((v) => String(v ?? '')).join('');
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });

  const url = new URL(req.url);
  const paymobSecret = Deno.env.get('PAYMOB_SECRET_KEY') || '';
  const paymobPublic = Deno.env.get('PAYMOB_PUBLIC_KEY') || '';
  const paymobHmacSecret = Deno.env.get('PAYMOB_HMAC_SECRET') || '';
  const generalPaymobInteg = Boolean(Deno.env.get('PAYMOB_INTEGRATION_IDS'));
  const hasAnyPaymobInteg = Boolean(
    generalPaymobInteg ||
    Deno.env.get('PAYMOB_CARD_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_WALLET_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_INSTAPAY_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_FAWRY_INTEGRATION_ID') ||
    Deno.env.get('PAYMOB_VALU_INTEGRATION_ID')
  );
  const kashierMid = Deno.env.get('KASHIER_MID') || '';
  const kashierKey = Deno.env.get('KASHIER_API_KEY') || '';
  const hasPaymob = Boolean(paymobSecret && paymobPublic && hasAnyPaymobInteg);
  const hasKashier = Boolean(kashierMid && kashierKey);

  // Honest live status endpoint — NEVER advertises sandbox/fake mode
  if (req.method === 'GET' && url.searchParams.get('action') === 'status') {
    return jsonRes({
      gatewayConfigured: hasPaymob || hasKashier,
      receiptAiEnabled: Boolean(Deno.env.get('GEMINI_API_KEY')),
      hasPaymob,
      hasKashier,
      activeProvider: hasPaymob ? 'paymob' : hasKashier ? 'kashier' : 'none',
      channels: {
        card: Boolean(Deno.env.get('PAYMOB_CARD_INTEGRATION_ID') || generalPaymobInteg || hasKashier),
        wallet: Boolean(Deno.env.get('PAYMOB_WALLET_INTEGRATION_ID') || generalPaymobInteg || hasKashier),
        instapay: Boolean(Deno.env.get('PAYMOB_INSTAPAY_INTEGRATION_ID') || generalPaymobInteg || hasKashier),
        fawry: Boolean(Deno.env.get('PAYMOB_FAWRY_INTEGRATION_ID') || generalPaymobInteg || hasKashier),
        valu: Boolean(Deno.env.get('PAYMOB_VALU_INTEGRATION_ID') || generalPaymobInteg || hasKashier),
      },
    }, 200);
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
  const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const admin = createClient(supabaseUrl, serviceKey);
  const provider = url.searchParams.get('provider') || '';

  try {
    const body = await req.json();

    if (provider === 'paymob') {
      if (!paymobHmacSecret) return jsonRes({ error: 'PAYMOB_HMAC_SECRET missing' }, 500);
      const receivedHmac = url.searchParams.get('hmac') || String(body?.hmac || '');
      const obj = body?.obj || body;
      const calcHmac = await hmacHex('SHA-512', paymobHmacSecret, paymobConcatString(obj));

      if (!receivedHmac || !timingSafeEqual(calcHmac, receivedHmac)) {
        return jsonRes({ error: 'Invalid Paymob HMAC signature' }, 401);
      }

      const merchantOrderId = String(
        obj.order?.merchant_order_id ||
        obj.merchant_order_id ||
        obj.special_reference ||
        obj.payment_key_claims?.extra?.order_id ||
        ''
      ).trim().toUpperCase();

      const { data: existing } = await admin.from('orders').select('*').eq('id', merchantOrderId).maybeSingle();
      if (!existing) return jsonRes({ error: 'Order not found' }, 404);
      if (existing.payment_status === 'paid') return jsonRes({ status: 'already_paid' }, 200);

      const paidSuccess =
        obj.success === true &&
        obj.pending !== true &&
        obj.error_occured !== true &&
        obj.is_voided !== true &&
        obj.is_refunded !== true;

      const expectedCents = Math.round(Number(existing.total) * 100);
      if (paidSuccess && Math.abs(Number(obj.amount_cents || 0) - expectedCents) > 5) {
        return jsonRes({ error: 'Amount mismatch' }, 400);
      }

      const prevDetails = (existing.payment_details && typeof existing.payment_details === 'object') ? existing.payment_details : {};
      if (paidSuccess) {
        await admin.from('orders').update({
          payment_status: 'paid',
          gateway_provider: 'paymob',
          gateway_tx_id: String(obj.id || ''),
          status: existing.status === 'جديد' ? 'قيد التجهيز' : existing.status,
          payment_details: {
            ...prevDetails,
            paymentStatus: 'تم الدفع أونلاين ✓ (Paymob HMAC Verified)',
            gatewayTxId: String(obj.id || ''),
            sourceType: String(obj.source_data?.type || ''),
            sourceSubType: String(obj.source_data?.sub_type || ''),
          },
        }).eq('id', existing.id);
      } else if (obj.pending !== true) {
        await admin.from('orders').update({
          payment_status: 'failed',
          gateway_provider: 'paymob',
          gateway_tx_id: String(obj.id || ''),
          payment_details: {
            ...prevDetails,
            paymentStatus: 'فشل الدفع أو أُلغي (Paymob)',
            gatewayTxId: String(obj.id || ''),
          },
        }).eq('id', existing.id);
      }

      return jsonRes({ status: 'ok' }, 200);
    }

    if (provider === 'kashier') {
      if (!kashierKey) return jsonRes({ error: 'KASHIER_API_KEY missing' }, 500);
      const dataObj = body?.data || body;
      const kashierSig = req.headers.get('x-kashier-signature') || String(body?.signature || dataObj?.signature || '');
      let validSig = false;

      if (Array.isArray(dataObj?.signatureKeys) && kashierSig) {
        const sortedKeys = [...dataObj.signatureKeys].sort();
        const sigString = sortedKeys.map((k) => `${k}=${dataObj[k]}`).join('&');
        const expected = await hmacHex('SHA-256', kashierKey, sigString);
        validSig = timingSafeEqual(expected, kashierSig);
      } else if (kashierSig) {
        const fields = ['paymentStatus', 'cardDataToken', 'maskedCard', 'merchantOrderId', 'orderId', 'cardBrand', 'orderReference', 'transactionId', 'amount', 'currency'];
        const sigString = fields.map((f) => `${f}=${dataObj[f] ?? 'null'}`).join('&');
        const expected = await hmacHex('SHA-256', kashierKey, sigString);
        validSig = timingSafeEqual(expected, kashierSig);
      }

      if (!validSig) return jsonRes({ error: 'Invalid Kashier signature' }, 401);

      const merchantOrderId = String(dataObj.merchantOrderId || dataObj.orderId || '').trim().toUpperCase();
      const { data: existing } = await admin.from('orders').select('*').eq('id', merchantOrderId).maybeSingle();
      if (!existing) return jsonRes({ error: 'Order not found' }, 404);
      if (existing.payment_status === 'paid') return jsonRes({ status: 'already_paid' }, 200);

      const statusUpper = String(dataObj.paymentStatus || dataObj.status || '').toUpperCase();
      const isPaidUpper = statusUpper === 'SUCCESS' || statusUpper === 'CAPTURED' || statusUpper === 'PAID';
      if (isPaidUpper && dataObj.amount != null && Math.abs(Number(dataObj.amount) - Number(existing.total)) > 1) {
        return jsonRes({ error: 'Amount mismatch' }, 400);
      }

      const prevDetails = (existing.payment_details && typeof existing.payment_details === 'object') ? existing.payment_details : {};
      await admin.from('orders').update({
        payment_status: isPaidUpper ? 'paid' : 'failed',
        gateway_provider: 'kashier',
        gateway_tx_id: String(dataObj.transactionId || dataObj.kashierOrderId || ''),
        status: isPaidUpper && existing.status === 'جديد' ? 'قيد التجهيز' : existing.status,
        payment_details: {
          ...prevDetails,
          paymentStatus: isPaidUpper ? 'تم الدفع أونلاين ✓ (Kashier Verified)' : 'فشل الدفع أو أُلغي (Kashier)',
          gatewayTxId: String(dataObj.transactionId || ''),
        },
      }).eq('id', existing.id);

      return jsonRes({ status: 'ok' }, 200);
    }

    return jsonRes({ error: 'Unknown provider' }, 400);
  } catch (err) {
    return jsonRes({ error: String((err as Error)?.message || 'Webhook error') }, 400);
  }
});
