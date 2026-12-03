<?php
/**
 * Mağaza Koruması: blok ödeme sayfası (WooCommerce Checkout bloğu) desteği.
 *
 * Blok ödeme sayfası siparişi /wp-json/wc/store/v1/checkout ile verir; klasik
 * formdaki gizli alan ve Turnstile kutusu orada yoktur. Bu dosya:
 *  - Ödeme sayfasına küçük bir betik ekler; betik sayfanın açıldığı anı
 *    imzalı zaman damgası olarak ve gerekiyorsa Turnstile anahtarını
 *    WooCommerce'in "extension data" alanıyla (namespace gh-shield)
 *    siparişe ekler.
 *  - store-guard.php'deki rest_pre_dispatch bu verileri kontrol eder
 *    (ghkale_sg_store_api_extra_checks).
 *
 * Store API'yi kendi işi için kullanan ödeme eklentileri (Apple Pay /
 * Google Pay düğmeleri, mobil uygulama) bu veriyi göndermez; onlar etkinse
 * bu kontroller UYGULANMAZ (aksi halde o düğmelerle verilen her sipariş
 * reddedilirdi) -- hız sınırı ve fren yine çalışır.
 *
 * Turnstile kutusu React ağacının içine (sipariş düğmesinin üstüne)
 * eklenir; React yeniden çizimde kaldırırsa MutationObserver geri koyar.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_SG_EXT_NS', 'gh-shield');

/** Blok ödemede ek kontroller (zaman damgası, Turnstile) bu sitede uygulanabilir mi. */
function ghkale_sg_block_checks_active() {
    return ghkale_sg_site_uses_block_checkout() && !ghkale_sg_store_api_dependents();
}

add_action('woocommerce_blocks_loaded', function () {
    if (!function_exists('woocommerce_store_api_register_endpoint_data') || !class_exists('Automattic\WooCommerce\StoreApi\Schemas\V1\CheckoutSchema')) {
        return;
    }
    woocommerce_store_api_register_endpoint_data(array(
        'endpoint' => Automattic\WooCommerce\StoreApi\Schemas\V1\CheckoutSchema::IDENTIFIER,
        'namespace' => GHKALE_SG_EXT_NS,
        'schema_callback' => function () {
            return array(
                't' => array('type' => 'string', 'context' => array(), 'arg_options' => array('sanitize_callback' => 'sanitize_text_field')),
                'ts' => array('type' => 'string', 'context' => array(), 'arg_options' => array('sanitize_callback' => 'sanitize_text_field')),
            );
        },
        'schema_type' => ARRAY_A,
    ));
});

add_action('wp_enqueue_scripts', function () {
    if (!function_exists('is_checkout') || !is_checkout() || is_wc_endpoint_url('order-received') || is_wc_endpoint_url('order-pay')) {
        return;
    }
    if (!ghkale_sg_block_checks_active() || ghkale_sg_exempt()) {
        return;
    }
    $need_ts = function_exists('ghkale_turnstile_checkout_required') && ghkale_turnstile_configured() && ghkale_turnstile_checkout_required();
    if (!ghkale_sg_on('honeypot') && !$need_ts) {
        return;
    }
    wp_register_script('ghkale-sg-blocks', false, array('wp-data', 'wc-blocks-data-store'), GHKALE_SHIELD_VERSION, true);
    wp_enqueue_script('ghkale-sg-blocks');
    wp_add_inline_script('ghkale-sg-blocks', 'window.ghSg=' . wp_json_encode(array(
        't' => ghkale_sg_sign_ts(time()),
        'ts' => $need_ts ? ghkale_turnstile_site_key() : '',
        'ns' => GHKALE_SG_EXT_NS,
    )) . ';', 'before');
    wp_add_inline_script('ghkale-sg-blocks', ghkale_sg_blocks_js());
    if ($need_ts) {
        wp_enqueue_script('ghkale-turnstile-explicit', 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=ghSgTsLoad', array('ghkale-sg-blocks'), null, true); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- Cloudflare Turnstile must be loaded from its exact URL, no version query
    }
});

function ghkale_sg_blocks_js() {
    return <<<'JS'
(function () {
  var cfg = window.ghSg || {}, data = { t: cfg.t || '', ts: '' }, STORE = 'wc/store/checkout', box = null, widget = null;
  function push() { try { wp.data.dispatch(STORE).setExtensionData(cfg.ns, data); } catch (e) {} }
  push();
  if (!cfg.ts) { return; }

  // Kutu sipariş düğmesi alanının hemen üstüne konur. React o alanı biraz
  // geç çizer; 5 sn içinde gelmezse (özel şablon) ödeme bloğunun altına.
  var fallback = false;
  setTimeout(function () { fallback = true; place(); }, 5000);
  function place() {
    if (box && box.isConnected) { return; }
    var actions = document.querySelector('.wc-block-checkout__actions');
    var root = document.querySelector('.wp-block-woocommerce-checkout');
    if (!actions && !(fallback && root)) { return; }
    box = document.createElement('div');
    box.className = 'gh-sg-turnstile';
    box.style.margin = '0 0 16px';
    if (actions) { actions.parentNode.insertBefore(box, actions); } else { root.parentNode.insertBefore(box, root.nextSibling); }
    widget = null;
    render();
  }
  function render() {
    if (!window.turnstile || !box || widget !== null) { return; }
    data.ts = ''; push();
    widget = window.turnstile.render(box, {
      sitekey: cfg.ts,
      'refresh-expired': 'auto',
      callback: function (tok) { data.ts = tok; push(); },
      'expired-callback': function () { data.ts = ''; push(); },
      'error-callback': function () { data.ts = ''; push(); }
    });
  }
  window.ghSgTsLoad = function () { render(); };
  new MutationObserver(function () { place(); }).observe(document.body, { childList: true, subtree: true });
  place();

  // Anahtar tek kullanımlık: sipariş hatayla dönerse yenisini al.
  var was = false;
  wp.data.subscribe(function () {
    var s = wp.data.select(STORE); if (!s) { return; }
    var now = s.isProcessing();
    if (was && !now && s.hasError() && window.turnstile && widget !== null) { try { window.turnstile.reset(widget); } catch (e) {} data.ts = ''; push(); }
    was = now;
  });
})();
JS;
}

/**
 * store-guard.php'nin rest_pre_dispatch'i blok ödemede bunu çağırır.
 * Dönüş: array(neden, http durumu) ya da null (geçti).
 */
function ghkale_sg_store_api_extra_checks($request) {
    if (!ghkale_sg_block_checks_active()) {
        return null;
    }
    $ext = $request->get_param('extensions');
    $mine = is_array($ext) && isset($ext[GHKALE_SG_EXT_NS]) && is_array($ext[GHKALE_SG_EXT_NS]) ? $ext[GHKALE_SG_EXT_NS] : array();

    if (ghkale_sg_on('honeypot')) {
        $elapsed = ghkale_sg_elapsed_from(isset($mine['t']) ? (string) $mine['t'] : '');
        if ($elapsed === null) {
            return array('honeypot', 403);
        }
        if ($elapsed < (int) ghkale_sg_settings()['min_seconds']) {
            return array('too_fast', 403);
        }
    }
    if (function_exists('ghkale_turnstile_checkout_required') && ghkale_turnstile_configured() && ghkale_turnstile_checkout_required()) {
        $ok = ghkale_turnstile_verify(isset($mine['ts']) ? (string) $mine['ts'] : '', ghkale_turnstile_current_ip());
        if ($ok === false) {
            return array('turnstile', 403);
        }
    }
    return null;
}
