import { createClient } from 'npm:@supabase/supabase-js@2.49.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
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

function formatPublicOrder(row: any) {
  const pd = (row.payment_details && typeof row.payment_details === 'object') ? row.payment_details : {};
  return {
    id: row.id,
    customerFirstName: String(row.customer_name || '').split(' ')[0],
    governorate: row.governorate,
    paymentMethod: row.payment_method,
    paymentStatus: pd.paymentStatus || '',
    paymentState: row.payment_status || 'pending',
    gatewayProvider: row.gateway_provider || '',
    gatewayTxId: row.gateway_tx_id || '',
    shippingMethod: row.shipping_method || 'توصيل قياسي',
    shippingFee: Number(row.shipping_fee || 0),
    codFee: Number(row.cod_fee || 0),
    items: row.items,
    total: Number(row.total || 0),
    status: row.status,
    createdAt: row.created_at,
  };
}

function normalizePhone(raw: string): string {
  const digits = String(raw || '').replace(/[^\d]/g, '');
  if (digits.startsWith('20') && digits.length === 12) return '0' + digits.slice(2);
  return digits;
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (req.method !== 'POST') return jsonRes({ error: 'Method not allowed' }, 405);

  try {
    const body = await req.json();
    const action = String(body?.action || 'track');
    const cleanId = String(body?.orderId ?? '').trim().replace(/^#/, '').toUpperCase();
    const cleanPhone = normalizePhone(String(body?.phone ?? ''));

    if (cleanId.length < 4) return jsonRes({ error: 'يرجى إدخال رقم الطلب الصحيح' }, 400);

    const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
    const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
    const admin = createClient(supabaseUrl, serviceKey);

    if (action === 'verify_redirect') {
      const rq = (body?.redirectQuery && typeof body.redirectQuery === 'object') ? body.redirectQuery : {};
      const { data: row } = await admin.from('orders').select('*').eq('id', cleanId).maybeSingle();
      if (!row) return jsonRes({ order: null }, 404);

      const paymobHmacSecret = Deno.env.get('PAYMOB_HMAC_SECRET') || '';
      const kashierKey = Deno.env.get('KASHIER_API_KEY') || '';

      if (rq.hmac && paymobHmacSecret && row.payment_status !== 'paid') {
        const fields = [
          'amount_cents', 'created_at', 'currency', 'error_occured', 'has_parent_transaction',
          'id', 'integration_id', 'is_3d_secure', 'is_auth', 'is_capture',
          'is_refunded', 'is_standalone_payment', 'is_voided', 'order', 'owner',
          'pending', 'source_data.pan', 'source_data.sub_type', 'source_data.type', 'success',
        ];
        const sigStr = fields.map((f) => String(rq[f] ?? '')).join('');
        const calc = await hmacHex('SHA-512', paymobHmacSecret, sigStr);
        const expectedCents = Math.round(Number(row.total) * 100);
        const amountMatches = Math.abs(Number(rq.amount_cents || 0) - expectedCents) <= 5;
        const merchantMatches = !rq.merchant_order_id || String(rq.merchant_order_id).trim().toUpperCase() === row.id;

        if (timingSafeEqual(calc, String(rq.hmac)) && amountMatches && merchantMatches) {
          const ok =
            String(rq.success) === 'true' &&
            String(rq.pending) !== 'true' &&
            String(rq.error_occured) !== 'true' &&
            String(rq.is_voided) !== 'true' &&
            String(rq.is_refunded) !== 'true';
          const prevPd = (row.payment_details && typeof row.payment_details === 'object') ? row.payment_details : {};
          const patch = ok
            ? {
                payment_status: 'paid',
                gateway_provider: 'paymob',
                gateway_tx_id: String(rq.id || ''),
                status: row.status === 'جديد' ? 'قيد التجهيز' : row.status,
                payment_details: { ...prevPd, paymentStatus: 'تم الدفع أونلاين ✓ (Paymob)', gatewayTxId: String(rq.id || '') },
              }
            : String(rq.pending) !== 'true'
            ? {
                payment_status: 'failed',
                gateway_provider: 'paymob',
                gateway_tx_id: String(rq.id || ''),
                payment_details: { ...prevPd, paymentStatus: 'فشل الدفع ✕ (Paymob)', gatewayTxId: String(rq.id || '') },
              }
            : null;
          if (patch) {
            await admin.from('orders').update(patch).eq('id', row.id);
            const { data: updated } = await admin.from('orders').select('*').eq('id', row.id).maybeSingle();
            if (updated) return jsonRes({ order: formatPublicOrder(updated) }, 200);
          }
        }
      }

      if (rq.signature && kashierKey && row.payment_status !== 'paid') {
        const kFields = ['paymentStatus', 'cardDataToken', 'maskedCard', 'merchantOrderId', 'orderId', 'cardBrand', 'orderReference', 'transactionId', 'amount', 'currency'];
        const sigStr = kFields.map((f) => `${f}=${rq[f] ?? 'null'}`).join('&');
        const calc = await hmacHex('SHA-256', kashierKey, sigStr);
        const targetId = String(rq.merchantOrderId || rq.orderId || '').trim().toUpperCase();
        const amountMatches = !rq.amount || Math.abs(Number(rq.amount || 0) - Number(row.total)) <= 1;

        if (timingSafeEqual(calc, String(rq.signature)) && (!targetId || targetId === row.id) && amountMatches) {
          const stUpper = String(rq.paymentStatus || '').toUpperCase();
          const ok = stUpper === 'SUCCESS' || stUpper === 'CAPTURED' || stUpper === 'PAID';
          const prevPd = (row.payment_details && typeof row.payment_details === 'object') ? row.payment_details : {};
          const patch = {
            payment_status: ok ? 'paid' : 'failed',
            gateway_provider: 'kashier',
            gateway_tx_id: String(rq.transactionId || ''),
            status: ok && row.status === 'جديد' ? 'قيد التجهيز' : row.status,
            payment_details: {
              ...prevPd,
              paymentStatus: ok ? 'تم الدفع أونلاين ✓ (Kashier)' : 'فشل الدفع ✕ (Kashier)',
              gatewayTxId: String(rq.transactionId || ''),
            },
          };
          await admin.from('orders').update(patch).eq('id', row.id);
          const { data: updated } = await admin.from('orders').select('*').eq('id', row.id).maybeSingle();
          if (updated) return jsonRes({ order: formatPublicOrder(updated) }, 200);
        }
      }

      return jsonRes({ order: formatPublicOrder(row) }, 200);
    }

    if (cleanPhone.length < 10) return jsonRes({ error: 'يرجى إدخال رقم الطلب ورقم الموبايل الصحيحين' }, 400);

    const { data, error } = await admin
      .from('orders')
      .select('*')
      .eq('id', cleanId)
      .eq('phone', cleanPhone)
      .limit(1);

    if (error) return jsonRes({ error: 'تعذر البحث عن الطلب حالياً' }, 500);
    const row = data?.[0];
    return jsonRes({ order: row ? formatPublicOrder(row) : null }, 200);
  } catch {
    return jsonRes({ error: 'طلب غير صالح' }, 400);
  }
});
