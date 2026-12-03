<?php
/**
 * "Bu dosya ne?" -- 3. adım: tarama kartındaki düğme, onay, panele istek ve
 * sonuç kartı. Kesin analiz explain.php'de, yapay zekâ çağrısı panelde
 * (panel.sitehizi.com/api/v1/explain, Gemini; anahtar eklentide YOK).
 *
 * Gönderilen: yalnız bu dosyanın içeriği (60 KB üstünde uyarı satırının
 * ±80 satırı), yolu, md5'i ve kesin analiz. Kullanıcı onay kutusunda ne
 * gideceğini ve boyutunu görür. Veritabanı bulgularında düğme çıkmaz.
 * Sonuç dosya md5'iyle sitede saklanır (son 50); dosya değişirse eski
 * açıklama gösterilmez.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_EXPLAIN_URL', 'https://panel.sitehizi.com/api/v1/explain');
define('GHKALE_EXPLAIN_FULL_MAX', 60000);

function ghkale_explain_saved($md5) {
    $all = (array) get_option('ghkale_explain_results', array());
    return isset($all[$md5]) && is_array($all[$md5]) ? $all[$md5] : null;
}

function ghkale_explain_save($md5, $res) {
    $all = (array) get_option('ghkale_explain_results', array());
    unset($all[$md5]);
    $all[$md5] = $res;
    if (count($all) > 50) {
        $all = array_slice($all, -50, null, true);
    }
    update_option('ghkale_explain_results', $all, false);
}

/** Panele gidecek içerik: küçük dosyada tamamı, büyükte uyarı satırının çevresi. */
function ghkale_explain_payload_content($abs, $line_no) {
    $content = (string) ghkale_scan_read_file($abs);
    if (strlen($content) <= GHKALE_EXPLAIN_FULL_MAX) {
        return array($content, false);
    }
    $lines = preg_split('/\r\n|\r|\n/', $content);
    $at = max(1, (int) $line_no);
    $slice = array_slice($lines, max(0, $at - 81), 161);
    $out = implode("\n", $slice);
    if (strlen($out) > GHKALE_EXPLAIN_FULL_MAX) {
        $out = substr($out, 0, GHKALE_EXPLAIN_FULL_MAX);
    }
    return array($out, true);
}

function ghkale_explain_finding($id) {
    global $wpdb;
    return $wpdb->get_row($wpdb->prepare('SELECT * FROM %i WHERE id = %d', ghkale_findings_table_name(), $id), ARRAY_A);
}

/** Onay kutusunda gösterilen boyut. */
function ghkale_explain_send_size($finding) {
    $abs = ghkale_abs_path($finding['file_path']);
    $size = is_file($abs) ? (int) filesize($abs) : 0;
    return $size <= GHKALE_EXPLAIN_FULL_MAX ? array($size, false) : array(min($size, GHKALE_EXPLAIN_FULL_MAX), true);
}

/**
 * Panele sorar, sonucu saklar. Dönüş: array(true, sonuç) ya da array(false, mesaj).
 * Ajax düğmesi ve test betikleri aynı yolu kullanır.
 */
function ghkale_explain_request($f) {
    $facts = $f ? ghkale_explain_facts($f) : null;
    if (!$facts) {
        return array(false, 'Dosya bulunamadı ya da okunamadı. Taramayı yeniden çalıştırın.');
    }
    $token = function_exists('ghkale_panel_site_token') ? ghkale_panel_site_token() : '';
    if (!$token) {
        return array(false, 'Bu açıklama SiteHızı panelinin hizmetidir: Bağlantı sekmesinden paneli bağlayın.');
    }
    $abs = ghkale_abs_path($f['file_path']);
    list($content, $partial) = ghkale_explain_payload_content($abs, $f['line_no']);
    $decoded = json_decode((string) $f['matched'], true) ?: array();
    $layers = ghkale_explain_unwrap((string) ghkale_scan_read_file($abs));
    $send = $facts;
    unset($send['decoded_excerpt']);
    $send['rule_label'] = $decoded['label'] ?? '';
    $send['decoded'] = $layers ? mb_substr(end($layers)['out'], 0, 20000) : '';

    $r = wp_remote_post(GHKALE_EXPLAIN_URL, array(
        'timeout' => 60,
        'body' => array(
            'site_token' => $token,
            'path' => $f['file_path'],
            'md5' => $facts['md5'],
            'content' => $content,
            'partial' => $partial ? 1 : 0,
            'facts' => wp_json_encode($send),
        ),
    ));
    if (is_wp_error($r)) {
        return array(false, 'SiteHızı sunucusuna ulaşılamadı. Birkaç dakika sonra yeniden deneyin.');
    }
    $data = json_decode(wp_remote_retrieve_body($r), true);
    if (!is_array($data)) {
        return array(false, 'Beklenmeyen yanıt. Birkaç dakika sonra yeniden deneyin.');
    }
    if (($data['status'] ?? '') === 'not_configured') {
        return array(false, 'Bu özellik henüz etkinleştirilmedi.');
    }
    if (($data['status'] ?? '') !== 'ok') {
        return array(false, sanitize_text_field($data['error'] ?? 'Açıklama alınamadı.'));
    }
    $res = array(
        'verdict' => sanitize_key($data['verdict']),
        'summary' => sanitize_text_field($data['summary']),
        'what_it_does' => array_map('sanitize_text_field', (array) $data['what_it_does']),
        'next_step' => sanitize_key($data['next_step']),
        'next_text' => sanitize_text_field($data['next_text']),
        'overridden' => !empty($data['overridden']),
        'ai_hidden' => !empty($data['ai_hidden']),
        'cached' => !empty($data['cached']),
        'remaining' => (int) ($data['remaining'] ?? 0),
        'at' => (int) ($data['explained_at'] ?? time()),
    );
    ghkale_explain_save($facts['md5'], $res);
    return array(true, $res);
}

add_action('wp_ajax_ghkale_explain', function () {
    if (!current_user_can('manage_options')) {
        wp_send_json_error(array('message' => 'Yetkiniz yok.'), 403);
    }
    check_ajax_referer('ghkale_explain');
    $f = ghkale_explain_finding(isset($_POST['finding_id']) ? (int) $_POST['finding_id'] : 0);
    list($ok, $res) = ghkale_explain_request($f);
    if (!$ok) {
        wp_send_json_error(array('message' => $res));
    }
    ob_start();
    ghkale_explain_render_result($f, ghkale_explain_facts($f), $res);
    wp_send_json_success(array('html' => ob_get_clean()));
});

/** Bulgu kartının altındaki yapay zekâ bölümü (düğme kartın eylemlerinde ayrıca). */
function ghkale_explain_render_panel($f) {
    $facts = ghkale_explain_facts($f);
    if (!$facts) {
        return;
    }
    $saved = ghkale_explain_saved($facts['md5']);
    list($size, $partial) = ghkale_explain_send_size($f);
    ?>
    <div class="gh-ai" data-gh-ai="<?php echo (int) $f['id']; ?>" <?php echo $saved ? '' : 'hidden'; ?>>
        <?php if ($saved): ghkale_explain_render_result($f, $facts, $saved); endif; ?>
        <template data-gh-consent>
            <div class="gh-ai-consent">
                <p><strong>Bu dosyayı açıklamak için SiteHızı sunucusuna göndereceğiz.</strong></p>
                <ul>
                    <li>Giden: <b><?php echo $partial ? 'bu dosyanın uyarı satırı çevresindeki bölümü' : 'yalnız bu dosyanın içeriği'; ?></b> (<?php echo esc_html(size_format($size)); ?>) ve dosya yolu.</li>
                    <li>Gitmeyen: veritabanı, müşteri ve ziyaretçi bilgileri, diğer dosyalar.</li>
                    <li>Açıklamayı bir yapay zekâ modeli (Google Gemini) yazar; dosya içeriği sunucumuzda saklanmaz.</li>
                </ul>
                <div class="gh-actions"><button type="button" class="button gh-b pri" data-gh-send>Gönder ve açıkla</button><button type="button" class="button gh-b sec" data-gh-cancel>Vazgeç</button></div>
            </div>
        </template>
    </div>
    <?php
}

function ghkale_explain_button($f) {
    if (!ghkale_explain_facts($f)) {
        return;
    }
    echo '<button type="button" class="button gh-b sec gh-ai-ask" data-gh-ask="' . (int) $f['id'] . '">'
        . '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5v.7"/><path d="M12 17h.01"/></svg>'
        . 'Bu dosya ne?</button>';
}

function ghkale_explain_render_result($f, $facts, $res) {
    $verdicts = array(
        'malicious' => array('high', 'Zararlı kod belirtileri güçlü'),
        'unclear' => array('mid', 'Belirsiz, bir uzman bakmalı'),
        'looks_normal' => array('ok', 'Normal eklenti koduna benziyor'),
    );
    $v = $verdicts[$res['verdict']] ?? $verdicts['unclear'];
    $danger = ghkale_explain_dangerous_functions();
    $post = admin_url('admin-post.php');
    ?>
    <div class="gh-ai-result">
        <div class="gh-ai-verdict"><span class="gh-pill <?php echo esc_attr($v[0]); ?>"><?php echo esc_html($v[1]); ?></span>
            <?php if ($res['overridden']): ?><span class="gh-meta">Bu seviye dosyadaki kesin işaretlerle belirlendi.</span>
            <?php elseif ($res['verdict'] === 'looks_normal'): ?><span class="gh-meta">Emin olmak için eklentiyi kaynağından yeniden kurup karşılaştırabilirsiniz.</span><?php endif; ?>
        </div>
        <p class="gh-ai-sum"><?php echo esc_html($res['summary']); ?></p>
        <div class="gh-ai-cols">
            <div class="gh-ai-box">
                <h4><span class="gh-pill info">Kesin</span>Dosyadan çıkarılanlar</h4>
                <dl class="gh-ai-kv">
                    <dt>Konum</dt><dd><?php echo esc_html($facts['location']['label']); ?></dd>
                    <?php if ($facts['location']['verify']): ?><dt>Karşılaştırma</dt><dd><?php echo esc_html($facts['location']['verify']); ?></dd><?php endif; ?>
                    <dt>Değişme</dt><dd><?php echo esc_html($facts['mtime'] ? wp_date('d.m.Y H:i', $facts['mtime']) : '?'); ?></dd>
                    <dt>Gizleme</dt><dd><?php echo $facts['layers'] ? esc_html(implode(' → ', $facts['layers'])) : 'Yok'; ?></dd>
                    <?php $fns = array_keys($facts['functions_hidden'] + $facts['functions']); if ($fns): ?><dt>Çağrılar</dt><dd><code><?php echo esc_html(implode(', ', $fns)); ?></code></dd><?php endif; ?>
                    <?php if ($facts['urls']): ?><dt>Adres</dt><dd><code><?php echo esc_html(implode('  ', array_map('ghkale_explain_defang', array_keys($facts['urls'])))); ?></code></dd><?php endif; ?>
                </dl>
            </div>
            <div class="gh-ai-box">
                <h4><span class="gh-pill low">Yorum</span><?php echo $res['ai_hidden'] ? 'Kesin işaretler' : 'Ne yapıyor'; ?></h4>
                <ul><?php foreach ($res['what_it_does'] as $w): ?><li><?php echo esc_html($w); ?></li><?php endforeach; ?></ul>
            </div>
        </div>
        <div class="gh-ai-next<?php echo $res['next_step'] === 'quarantine' ? '' : ' calm'; ?>">
            <p><strong>Önerilen adım:</strong> <?php echo esc_html($res['next_text']); ?></p>
            <?php if ($res['next_step'] === 'ignore'): ?>
                <form method="post" action="<?php echo esc_url($post); ?>">
                    <?php wp_nonce_field('ghkale_ignore_finding'); ?><input type="hidden" name="action" value="ghkale_ignore_finding"><input type="hidden" name="finding_id" value="<?php echo (int) $f['id']; ?>">
                    <button type="submit" class="button gh-b sec">Yoksay</button>
                </form>
            <?php endif; ?>
        </div>
        <p class="gh-ai-fine">Bu açıklama bir yapay zekâ yorumudur ve yanılabilir; dosyanın zararsız olduğunu garanti etmez. "Kesin" kutusundakiler doğrudan dosyadan okunmuştur. Açıklama <?php echo esc_html(wp_date('d.m.Y H:i', $res['at'])); ?> · dosya değişmedikçe yeniden sorulmaz<?php if (isset($res['remaining']) && $res['remaining'] < 100): ?> · bugün kalan hak: <?php echo (int) $res['remaining']; ?><?php endif; ?>.</p>
    </div>
    <?php
}

/** Tarama sayfasına stil + betik (yalnız o sayfada). */
add_action('admin_enqueue_scripts', function ($hook) {
    if (strpos($hook, 'guvenhizi-scan') === false) {
        return;
    }
    wp_register_style('ghkale-explain', false, array('ghkale-shield-admin'), GHKALE_SHIELD_VERSION);
    wp_enqueue_style('ghkale-explain');
    wp_add_inline_style('ghkale-explain', '
.gh-ai[hidden]{display:none}
.gh-ai{border-top:1px solid var(--gh-border);padding:1rem 1.35rem 1.1rem;background:var(--gh-bg);display:grid;gap:.85rem}
.gh-ai p{margin:0}
.gh-ai-consent{display:grid;gap:.6rem}
.gh-ai-consent ul{margin:0;padding-left:1.1rem;color:var(--gh-ink-secondary);list-style:disc}
.gh-ai-consent li b{color:var(--gh-ink)}
.gh-ai-wait{display:flex;align-items:center;gap:.6rem;color:var(--gh-ink-secondary)}
.gh-ai-wait i{width:8px;height:8px;border-radius:50%;background:var(--gh-action);animation:ghAiP 1s infinite ease-in-out}
.gh-ai-wait i:nth-child(2){animation-delay:.15s}.gh-ai-wait i:nth-child(3){animation-delay:.3s}
@keyframes ghAiP{0%,100%{opacity:.25}50%{opacity:1}}
@media (prefers-reduced-motion:reduce){.gh-ai-wait i{animation:none;opacity:.7}}
.gh-ai-err{background:var(--gh-warn-bg);color:var(--gh-warn-ink);border-radius:10px;padding:.6rem .85rem}
.gh-ai-result{display:grid;gap:.85rem}
.gh-ai-verdict{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem}
.gh-ai-sum{font-size:.95rem;max-width:72ch}
.gh-ai-cols{display:grid;grid-template-columns:1fr 1fr;gap:.85rem}
@media (max-width:900px){.gh-ai-cols{grid-template-columns:1fr}}
.gh-ai-box{background:var(--gh-surface);border:1px solid var(--gh-border);border-radius:10px;padding:.75rem .9rem;display:grid;gap:.5rem;align-content:start;min-width:0}
.gh-ai-box h4{margin:0;font-size:.8rem;display:flex;gap:.5rem;align-items:center}
.gh-ai-box ul{margin:0;padding-left:1.1rem;list-style:disc;display:grid;gap:.3rem}
.gh-ai-kv{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:.25rem .75rem;font-size:.82rem}
.gh-ai-kv dt{color:var(--gh-ink-secondary)}.gh-ai-kv dd{margin:0;min-width:0;word-break:break-word}
.gh-ai-next{border-left:3px solid var(--gh-danger);padding:.2rem 0 .2rem .75rem;display:grid;gap:.5rem;justify-items:start}
.gh-ai-next.calm{border-left-color:var(--gh-action)}
.gh-ai-fine{font-size:.76rem;color:var(--gh-ink-secondary);max-width:80ch}
.gh-ai-ask svg{vertical-align:-3px;margin-right:4px}
');
    wp_register_script('ghkale-explain', false, array('jquery'), GHKALE_SHIELD_VERSION, true);
    wp_enqueue_script('ghkale-explain');
    wp_add_inline_script('ghkale-explain', 'window.ghExplain=' . wp_json_encode(array('ajax' => admin_url('admin-ajax.php'), 'nonce' => wp_create_nonce('ghkale_explain'))) . ';
(function($){
  $(document).on("click","[data-gh-ask]",function(){
    var id=$(this).data("gh-ask"), $p=$("[data-gh-ai="+id+"]");
    if(!$p.length)return;
    if(!$p.prop("hidden") && $p.data("state")==="consent"){ $p.prop("hidden",true).data("state",""); return; }
    if($p.find(".gh-ai-result").length && !$p.prop("hidden")){ $p.prop("hidden",true); return; }
    if($p.find(".gh-ai-result").length){ $p.prop("hidden",false); return; }
    $p.children(":not(template)").remove();
    $p.append($p.find("template[data-gh-consent]").html()).prop("hidden",false).data("state","consent");
  });
  $(document).on("click","[data-gh-cancel]",function(){ var $p=$(this).closest("[data-gh-ai]"); $p.prop("hidden",true).data("state",""); });
  $(document).on("click","[data-gh-send]",function(){
    var $p=$(this).closest("[data-gh-ai]"), id=$p.data("gh-ai");
    $p.children(":not(template)").remove();
    $p.append("<div class=\"gh-ai-wait\" role=\"status\"><i></i><i></i><i></i><span>Dosya inceleniyor, 10–30 saniye sürebilir…</span></div>").data("state","wait");
    $.post(ghExplain.ajax,{action:"ghkale_explain",_ajax_nonce:ghExplain.nonce,finding_id:id}).done(function(r){
      $p.children(":not(template)").remove();
      if(r&&r.success){ $p.append(r.data.html).data("state","done"); }
      else{ $p.append($("<p class=\"gh-ai-err\"></p>").text((r&&r.data&&r.data.message)||"Açıklama alınamadı.")).data("state","err"); }
    }).fail(function(){ $p.children(":not(template)").remove(); $p.append("<p class=\"gh-ai-err\">Bağlantı hatası. Birkaç dakika sonra yeniden deneyin.</p>").data("state","err"); });
  });
})(jQuery);');
});
