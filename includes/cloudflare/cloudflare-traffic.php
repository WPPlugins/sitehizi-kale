<?php
/**
 * Son 24 saatin trafik özeti -- saldırı anında "kim, nereden, hangi
 * sayfaya" sorusunu Cloudflare'in kendi verisiyle cevaplar. Saldırı Modu'nu
 * açmadan önce bakılacak yer; ücretli teşhis hizmetinin de dayanağı.
 *
 * Ücretsiz planda (gerçek zone'da, 2026-10-28 doğrulandı):
 * - firewallEventsAdaptiveGroups YOK -- güvenlik olayları ayrı okunamıyor.
 * - httpRequestsAdaptiveGroups VAR: clientIP, clientCountryName,
 *   clientRequestPath, userAgent, edgeResponseStatus, securityAction,
 *   securitySource, cacheStatus. clientAsn ve botManagementDecision YOK.
 * - httpRequests1hGroups VAR: saatlik requests/cachedRequests/threats/uniques.
 * Adaptive gruplar örneklenmiş veridir -- tablolardaki sayılar yaklaşık.
 *
 * Tek GraphQL isteği (alias'larla), sonuç 10 dk transient'ta. Token'da
 * "Zone → Analytics: Read" izni gerekir.
 */

if (!defined('ABSPATH')) {
    exit;
}

define('GHKALE_CF_TRAFFIC_CACHE_TTL', 10 * MINUTE_IN_SECONDS);

function ghkale_cf_graphql($token, $query, $variables) {
    $r = wp_remote_post('https://api.cloudflare.com/client/v4/graphql', array(
        'timeout' => 20,
        'headers' => array(
            'Authorization' => 'Bearer ' . $token,
            'Content-Type' => 'application/json',
        ),
        'body' => wp_json_encode(array('query' => $query, 'variables' => $variables)),
    ));
    if (is_wp_error($r)) {
        return array('ok' => false, 'error' => $r->get_error_message());
    }
    $payload = json_decode(wp_remote_retrieve_body($r), true);
    if (!is_array($payload)) {
        return array('ok' => false, 'error' => 'Cloudflare GraphQL HTTP ' . wp_remote_retrieve_response_code($r) . ' döndürdü (beklenmeyen yanıt).');
    }
    if (!empty($payload['errors'])) {
        return array('ok' => false, 'error' => (string) ($payload['errors'][0]['message'] ?? 'bilinmeyen hata'));
    }
    return array('ok' => true, 'data' => $payload['data'] ?? array());
}

function ghkale_cf_traffic_query() {
    $adaptive = 'filter: {datetime_geq: $since, datetime_leq: $until}, orderBy: [count_DESC]';
    return 'query ($zone: String!, $since: Time!, $until: Time!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    hours: httpRequests1hGroups(limit: 24, filter: {datetime_geq: $since, datetime_lt: $until}, orderBy: [datetime_ASC]) {
      dimensions { datetime } sum { requests cachedRequests threats } uniq { uniques }
    }
    ips: httpRequestsAdaptiveGroups(limit: 10, ' . $adaptive . ') { count dimensions { clientIP clientCountryName } }
    paths: httpRequestsAdaptiveGroups(limit: 10, ' . $adaptive . ') { count dimensions { clientRequestPath } }
    pathinfo: httpRequestsAdaptiveGroups(limit: 60, ' . $adaptive . ') { count dimensions { clientRequestPath edgeResponseStatus userAgent } }
    agents: httpRequestsAdaptiveGroups(limit: 8, ' . $adaptive . ') { count dimensions { userAgent } }
    actions: httpRequestsAdaptiveGroups(limit: 10, ' . $adaptive . ') { count dimensions { securityAction securitySource } }
    statuses: httpRequestsAdaptiveGroups(limit: 8, ' . $adaptive . ') { count dimensions { edgeResponseStatus } }
  } }
}';
}

/**
 * Ham GraphQL sonucunu sayfanın kullanacağı biçime çevirir. Ayrı fonksiyon
 * çünkü yorum mantığı (zirve oranı, tek IP payı) ağ isteği olmadan test
 * edilebilmeli.
 */
function ghkale_cf_traffic_shape($zone_data) {
    $hours = array();
    $total = $cached = $threats = $uniques = 0;
    foreach ((array) ($zone_data['hours'] ?? array()) as $h) {
        $req = (int) ($h['sum']['requests'] ?? 0);
        $hours[] = array('t' => strtotime($h['dimensions']['datetime'] ?? ''), 'requests' => $req);
        $total += $req;
        $cached += (int) ($h['sum']['cachedRequests'] ?? 0);
        $threats += (int) ($h['sum']['threats'] ?? 0);
        $uniques = max($uniques, (int) ($h['uniq']['uniques'] ?? 0));
    }

    $rows = function ($key, $fn) use ($zone_data) {
        $out = array();
        foreach ((array) ($zone_data[$key] ?? array()) as $g) {
            $out[] = $fn($g['dimensions'] ?? array(), (int) ($g['count'] ?? 0));
        }
        return $out;
    };

    $actions = $rows('actions', function ($d, $n) {
        return array('action' => (string) ($d['securityAction'] ?? ''), 'source' => (string) ($d['securitySource'] ?? ''), 'count' => $n);
    });
    $mitigated = 0;
    $sampled_total = 0;
    foreach ($actions as $a) {
        $sampled_total += $a['count'];
        if (!in_array($a['action'], array('', 'unknown', 'allow', 'skip', 'log'), true)) {
            $mitigated += $a['count'];
        }
    }

    $ips = $rows('ips', function ($d, $n) {
        return array('ip' => (string) ($d['clientIP'] ?? ''), 'country' => (string) ($d['clientCountryName'] ?? ''), 'count' => $n);
    });

    return array(
        'total' => $total,
        'cached_pct' => $total > 0 ? (int) round($cached * 100 / $total) : 0,
        'threats' => $threats,
        'uniques_peak_hour' => $uniques,
        'mitigated' => $mitigated,
        'hours' => $hours,
        'ips' => $ips,
        'paths' => ghkale_cf_traffic_path_notes($rows('paths', function ($d, $n) {
            return array('path' => (string) ($d['clientRequestPath'] ?? ''), 'count' => $n);
        }), $rows('pathinfo', function ($d, $n) {
            return array('path' => (string) ($d['clientRequestPath'] ?? ''), 'status' => (int) ($d['edgeResponseStatus'] ?? 0), 'agent' => (string) ($d['userAgent'] ?? ''), 'count' => $n);
        })),
        'agents' => $rows('agents', function ($d, $n) {
            return array('agent' => (string) ($d['userAgent'] ?? ''), 'count' => $n);
        }),
        'actions' => $actions,
        'statuses' => $rows('statuses', function ($d, $n) {
            return array('status' => (int) ($d['edgeResponseStatus'] ?? 0), 'count' => $n);
        }),
        'sampled_total' => $sampled_total,
        'signal' => ghkale_cf_traffic_signal($hours, $ips, $sampled_total),
    );
}

/**
 * En çok istenen adreslere kısa açıklama ekler (2026-11-14): adres sitede
 * yoksa (404/410) ve isteklerin çoğu tek bir istemciden geliyorsa bunu yazar.
 * Örnek: "Sitede böyle bir sayfa yok · isteklerin %100'ü MJ12bot". Kullanıcı
 * tanımadığı bir adresi görünce paniğe kapılmasın, nedenini görsün.
 */
function ghkale_cf_traffic_path_notes($paths, $info) {
    foreach ($paths as &$p) {
        $st = array();
        $ag = array();
        $sum = 0;
        foreach ($info as $i) {
            if ($i['path'] !== $p['path']) {
                continue;
            }
            $sum += $i['count'];
            $st[$i['status']] = ($st[$i['status']] ?? 0) + $i['count'];
            $l = ghkale_cf_agent_label($i['agent']);
            $ag[$l[0]] = array(($ag[$l[0]][0] ?? 0) + $i['count'], $l[1]);
        }
        $p['note'] = '';
        $p['missing'] = false;
        if ($sum < 20) {
            continue;
        }
        $parts = array();
        $gone = ($st[404] ?? 0) + ($st[410] ?? 0);
        if ($gone * 100 >= $sum * 80) {
            $parts[] = 'Sitenizde böyle bir sayfa yok (' . (($st[410] ?? 0) > ($st[404] ?? 0) ? '410' : '404') . ')';
            $p['missing'] = true;
        }
        uasort($ag, function ($a, $b) { return $b[0] <=> $a[0]; });
        $top = key($ag);
        $pct = (int) round($ag[$top][0] * 100 / $sum);
        if ($pct >= 60 && $ag[$top][1] !== 'tarayıcı') {
            $parts[] = sprintf('isteklerin %%%d\'i %s%s', $pct, $top, $ag[$top][1] ? ' (' . $ag[$top][1] . ')' : '');
            $p['agent'] = $top;
            $p['agent_pct'] = $pct;
        }
        $p['note'] = implode(' · ', $parts);
    }
    unset($p);
    return $paths;
}

/**
 * Tek cümlelik yorum -- yalnız GÜÇLÜ sinyalde. Zirve saat, diğer saatlerin
 * ortancasının 5 katından fazla VE saatte 1.000+ istekse; ya da tek bir IP
 * örneklenmiş trafiğin %30'undan fazlasıysa. Düşük trafikli sitelerde
 * gürültüden alarm üretmemek için mutlak taban var. null = yorum yok.
 */
function ghkale_cf_traffic_signal($hours, $ips, $sampled_total) {
    $counts = array_map(function ($h) { return $h['requests']; }, $hours);
    if (count($counts) >= 6) {
        $peak = max($counts);
        $rest = $counts;
        unset($rest[array_search($peak, $rest, true)]);
        sort($rest);
        $median = $rest ? $rest[(int) floor(count($rest) / 2)] : 0;
        if ($peak >= 1000 && $median > 0 && $peak >= 5 * $median) {
            return array('type' => 'spike', 'ratio' => (int) round($peak / $median), 'peak' => $peak);
        }
    }
    if ($sampled_total >= 500 && !empty($ips[0]) && $ips[0]['count'] * 100 / $sampled_total > 30) {
        return array('type' => 'single_ip', 'ip' => $ips[0]['ip'], 'pct' => (int) round($ips[0]['count'] * 100 / $sampled_total));
    }
    return null;
}

/** Önbellekli özet. $force = "Yenile" düğmesi. Başarısızlık 2 dk tutulur -- her sayfa açılışında 20 sn'lik istek atılmasın, izin düzeltilince de "Şimdi Yenile" hemen dener. */
function ghkale_cf_traffic_summary($force = false) {
    if (!$force) {
        $cached = get_transient('ghkale_cf_traffic_summary');
        if (is_array($cached)) {
            return $cached;
        }
    }
    $token = ghkale_cf_get_token();
    $zone_id = ghkale_cf_zone_id();
    if (!$token || !$zone_id) {
        return array('ok' => false, 'error' => 'Cloudflare bağlı değil.');
    }

    $until = time();
    $r = ghkale_cf_graphql($token, ghkale_cf_traffic_query(), array(
        'zone' => $zone_id,
        'since' => gmdate('Y-m-d\TH:00:00\Z', $until - DAY_IN_SECONDS),
        'until' => gmdate('Y-m-d\TH:i:s\Z', $until),
    ));
    if (!$r['ok']) {
        $hint = preg_match('/authenticat|authoriz|authz|permission/i', $r['error'])
            ? ' Token\'a "Zone → Analytics: Read" izni eklenmeli.'
            : '';
        $fail = array('ok' => false, 'error' => $r['error'] . $hint);
        set_transient('ghkale_cf_traffic_summary', $fail, 2 * MINUTE_IN_SECONDS);
        return $fail;
    }

    $summary = array('ok' => true, 'fetched_at' => $until) + ghkale_cf_traffic_shape($r['data']['viewer']['zones'][0] ?? array());
    set_transient('ghkale_cf_traffic_summary', $summary, GHKALE_CF_TRAFFIC_CACHE_TTL);
    return $summary;
}

function ghkale_cf_traffic_action_label($action, $source) {
    $labels = array(
        'block' => 'Engellendi',
        'managed_challenge' => 'Doğrulama gösterildi',
        'challenge' => 'Doğrulama gösterildi',
        'js_challenge' => 'JS doğrulaması',
        'jschallenge' => 'JS doğrulaması',
        'unknown' => 'Normal geçti',
        '' => 'Normal geçti',
    );
    $sources = array(
        'firewallManaged' => 'hazır WAF kuralları',
        'firewallCustom' => 'özel kural',
        'firewallrules' => 'özel kural',
        'ratelimit' => 'hız sınırı',
        'botFight' => 'Bot Mücadele Modu',
        'securitylevel' => 'güvenlik seviyesi',
        'ip' => 'IP kuralı',
        'country' => 'ülke kuralı',
        'bic' => 'tarayıcı bütünlük kontrolü',
        'hot' => 'bağlantı koruması',
        'validation' => 'istek doğrulama',
    );
    $label = $labels[$action] ?? $action;
    if ($source !== '' && $source !== 'unknown') {
        $label .= ' — ' . ($sources[$source] ?? $source);
    }
    return $label;
}

/**
 * Ham User-Agent'ı okunur ada çevirir: array(ad, etiket). Bilinen izleme ve
 * arama botları adıyla, tarayıcılar "Chrome 120 · Windows" gibi, kimliksiz
 * istekler tek başlık altında. Ham değer sayfada title olarak kalır.
 */
function ghkale_cf_agent_label($ua) {
    $ua = trim((string) $ua);
    if ($ua === '' || $ua === 'Mozilla/5.0') {
        return array('Kimliksiz istemci', $ua === '' ? 'boş kimlik' : 'yalnız "Mozilla/5.0"');
    }
    $known = array(
        'HetrixTools' => array('HetrixTools', 'uptime izleme'),
        'UptimeRobot' => array('UptimeRobot', 'uptime izleme'),
        'Pingdom' => array('Pingdom', 'uptime izleme'),
        'StatusCake' => array('StatusCake', 'uptime izleme'),
        'Better Uptime' => array('Better Stack', 'uptime izleme'),
        'Site24x7' => array('Site24x7', 'uptime izleme'),
        'Googlebot' => array('Googlebot', 'Google arama'),
        'Google-InspectionTool' => array('Google denetim aracı', 'Search Console'),
        'bingbot' => array('Bingbot', 'Bing arama'),
        'YandexBot' => array('YandexBot', 'Yandex arama'),
        'AhrefsBot' => array('AhrefsBot', 'SEO tarayıcı'),
        'SemrushBot' => array('SemrushBot', 'SEO tarayıcı'),
        'MJ12bot' => array('MJ12bot', 'SEO tarayıcı'),
        'DotBot' => array('DotBot', 'SEO tarayıcı'),
        'PetalBot' => array('PetalBot', 'arama botu'),
        'GPTBot' => array('GPTBot', 'yapay zekâ tarayıcı'),
        'ClaudeBot' => array('ClaudeBot', 'yapay zekâ tarayıcı'),
        'facebookexternalhit' => array('Facebook', 'bağlantı önizleme'),
        'WordPress/' => array('WordPress', 'sunucudan istek (cron, pingback)'),
    );
    foreach ($known as $needle => $label) {
        if (stripos($ua, $needle) !== false) {
            return $label;
        }
    }
    if (preg_match('~compatible;\s*([^;/)]+)~i', $ua, $m)) {
        return array(trim($m[1]), 'bot');
    }
    if (preg_match('~(curl|wget|python-requests|Go-http-client|okhttp|Java)/~i', $ua, $m)) {
        return array($m[1], 'betik / araç');
    }
    $os = stripos($ua, 'Windows') !== false ? 'Windows' : (stripos($ua, 'Android') !== false ? 'Android' : (preg_match('~iPhone|iPad~', $ua) ? 'iOS' : (stripos($ua, 'Mac OS') !== false ? 'macOS' : (stripos($ua, 'Linux') !== false ? 'Linux' : ''))));
    foreach (array('Edg' => 'Edge', 'OPR' => 'Opera', 'Firefox' => 'Firefox', 'Chrome' => 'Chrome', 'Version' => 'Safari') as $tok => $name) {
        if (preg_match('~' . $tok . '/(\d+)~', $ua, $m)) {
            return array(trim($name . ' ' . $m[1] . ($os ? ' · ' . $os : '')), 'tarayıcı');
        }
    }
    return array(mb_strimwidth($ua, 0, 40, '…'), '');
}

/**
 * "Öne çıkanlar": yalnızca veriden doğrudan okunan, sayıyla desteklenen
 * gözlemler. Eylem önermez (zayıf sinyal kuralı); güçlü sinyaller zaten
 * ghkale_cf_traffic_signal() uyarısında.
 */
function ghkale_cf_traffic_highlights($s) {
    $out = array();
    $base = max(1, (int) $s['sampled_total']);
    if (!empty($s['agents'][0])) {
        $top = $s['agents'][0];
        $label = ghkale_cf_agent_label($top['agent']);
        $pct = (int) round($top['count'] * 100 / $base);
        if ($pct >= 30 && $label[1] !== 'tarayıcı') {
            $out[] = sprintf('İsteklerin <strong>%%%d\'i (%s)</strong> tek bir istemciden: %s%s. Gerçek ziyaretçi trafiği bunun altında.',
                $pct, esc_html(number_format_i18n($top['count'])), esc_html($label[0]), $label[1] ? ' (' . esc_html($label[1]) . ')' : '');
        }
    }
    $tp = $s['paths'][0] ?? null;
    if ($tp && !empty($tp['missing']) && !empty($tp['agent']) && $tp['count'] >= 500) {
        $out[] = sprintf('En çok istenen adres <code>%s</code> sitenizde yok; isteklerin %%%d\'i %s\'tan geliyor. Bot, adresi başka bir yerden (eski bir sayfa, yönlendirme ya da başka bir siteden bağlantı) öğrenmiş. Kurallara uyan botlarda robots.txt\'ye <code>Disallow</code> satırı eklemek yeter.',
            esc_html(preg_replace('~^/+~', '/', $tp['path'])), (int) $tp['agent_pct'], esc_html($tp['agent']));
    }
    $readme = 0;
    foreach ($s['paths'] as $p) {
        if (preg_match('~/(readme|changelog)\.txt$~i', $p['path'])) {
            $readme += $p['count'];
        }
    }
    if ($readme >= 100) {
        $out[] = sprintf('Eklenti/tema <code>readme.txt</code> dosyalarına %s istek var. Kurulu sürümleri yoklayan tarayıcı botların tipik izi; güncel eklentilerde tek başına risk değildir.', esc_html(number_format_i18n($readme)));
    }
    if ($s['total'] >= 1000 && $s['cached_pct'] < 20) {
        $out[] = sprintf('İsteklerin yalnızca %%%d\'i Cloudflare önbelleğinden sunuldu; kalanı sunucunuza ulaştı.', (int) $s['cached_pct']);
    }
    return $out;
}

function ghkale_cf_render_traffic_section() {
    $s = ghkale_cf_traffic_summary();
    $chev = ghkale_ui_icon('chev', 14);
    $num = function ($n) { return number_format_i18n($n); };
    ?>
    <div class="gh-block">
    <div class="gh-block-head">
        <h2 class="gh-h2">Son 24 saat trafiği</h2>
        <?php if ($s['ok']): ?><p>Cloudflare'in örneklenmiş verisi, sayılar yaklaşıktır. <?php echo esc_html(wp_date('H:i', $s['fetched_at'])); ?>'de güncellendi.</p><?php endif; ?>
    </div>
    <div class="gh-card">
        <?php if (!$s['ok']): ?>
            <div class="gh-row"><div class="gh-row-main"><p>Trafik verisi okunamadı: <?php echo esc_html($s['error']); ?></p></div></div>
        <?php else: ?>
            <div class="gh-prose" style="padding-top:1.1rem;display:flex;flex-direction:column;gap:1.1rem">
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:0.9rem">
                    <div><div class="gh-eyebrow">Toplam istek</div><strong style="font-family:var(--gh-font-mono);font-size:1.45rem"><?php echo esc_html($num($s['total'])); ?></strong></div>
                    <div><div class="gh-eyebrow">Cloudflare önbelleğinden</div><strong style="font-family:var(--gh-font-mono);font-size:1.45rem">%<?php echo esc_html($s['cached_pct']); ?></strong></div>
                    <div><div class="gh-eyebrow">Engellenen / doğrulanan</div><strong style="font-family:var(--gh-font-mono);font-size:1.45rem"><?php echo esc_html($num($s['mitigated'])); ?></strong></div>
                    <div><div class="gh-eyebrow">En yoğun saatte tekil ziyaretçi</div><strong style="font-family:var(--gh-font-mono);font-size:1.45rem"><?php echo esc_html($num($s['uniques_peak_hour'])); ?></strong></div>
                </div>

                <?php $max = max(1, max(array_map(function ($h) { return $h['requests']; }, $s['hours'] ?: array(array('requests' => 0))))); ?>
                <div style="display:flex;align-items:flex-end;gap:3px;height:60px" role="img" aria-label="Saatlik istek sayısı">
                    <?php foreach ($s['hours'] as $h): ?>
                        <div title="<?php echo esc_attr(wp_date('H:00', $h['t']) . ' — ' . number_format_i18n($h['requests']) . ' istek'); ?>"
                             style="flex:1;background:var(--gh-accent,#1d6b55);opacity:0.7;border-radius:3px 3px 0 0;min-height:1px;height:<?php echo esc_attr(max(1, round($h['requests'] * 100 / $max))); ?>%"></div>
                    <?php endforeach; ?>
                </div>

                <?php if ($s['signal'] && $s['signal']['type'] === 'spike'): ?>
                    <p class="gh-c-warn" style="margin:0"><strong>En yoğun saat, günün geri kalanının yaklaşık <?php echo esc_html($s['signal']['ratio']); ?> katı.</strong> Bu bir saldırı olabilir; aşağıdaki tablolardan kaynağına bakın, sürüyorsa Saldırı Modu'nu değerlendirin.</p>
                <?php elseif ($s['signal'] && $s['signal']['type'] === 'single_ip'): ?>
                    <p class="gh-c-warn" style="margin:0"><strong>İsteklerin yaklaşık %<?php echo esc_html($s['signal']['pct']); ?>'i tek bir IP'den (<?php echo esc_html($s['signal']['ip']); ?>) geliyor.</strong> Bu sizin izleme servisiniz ya da sunucunuz değilse IP Yasak Listesi'ne eklemeyi değerlendirin.</p>
                <?php endif; ?>

                <?php $hl = ghkale_cf_traffic_highlights($s); if ($hl): ?>
                    <div style="background:var(--gh-bg);border-radius:10px;padding:0.85rem 1rem;display:flex;flex-direction:column;gap:0.35rem">
                        <strong style="font-size:0.84rem">Öne çıkanlar</strong>
                        <?php foreach ($hl as $line): ?><p style="margin:0">• <?php echo wp_kses($line, array('strong' => array(), 'code' => array())); ?></p><?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1.2rem">
                    <div>
                        <div class="gh-eyebrow" style="margin-bottom:0.3rem">En çok istek atan IP'ler</div>
                        <?php foreach (array_slice($s['ips'], 0, 5) as $r): ?>
                            <div style="display:flex;justify-content:space-between;gap:1rem;padding:0.4rem 0;border-top:1px solid #F0EEE9"><span class="gh-meta" style="color:var(--gh-ink)"><?php echo esc_html($r['ip']); ?> <span style="color:var(--gh-ink-secondary)"><?php echo esc_html($r['country']); ?></span></span><span class="gh-meta"><?php echo esc_html($num($r['count'])); ?></span></div>
                        <?php endforeach; ?>
                    </div>
                    <div>
                        <div class="gh-eyebrow" style="margin-bottom:0.3rem">En çok istenen adresler</div>
                        <?php foreach (array_slice($s['paths'], 0, 5) as $r): ?>
                            <div style="display:flex;justify-content:space-between;gap:1rem;padding:0.4rem 0;border-top:1px solid #F0EEE9"><span class="gh-meta" style="color:var(--gh-ink);word-break:break-all"><?php echo esc_html(preg_replace('~^/+~', '/', $r['path'])); ?><?php if (!empty($r['note'])): ?><span style="display:block;font-family:var(--gh-font-ui);font-size:0.74rem;color:var(--gh-ink-secondary);margin-top:0.1rem"><?php echo esc_html($r['note']); ?></span><?php endif; ?></span><span class="gh-meta"><?php echo esc_html($num($r['count'])); ?></span></div>
                        <?php endforeach; ?>
                    </div>
                    <div>
                        <div class="gh-eyebrow" style="margin-bottom:0.3rem">Kim geliyor</div>
                        <?php foreach (array_slice($s['agents'], 0, 5) as $r): $l = ghkale_cf_agent_label($r['agent']); ?>
                            <div style="display:flex;justify-content:space-between;gap:1rem;padding:0.4rem 0;border-top:1px solid #F0EEE9" title="<?php echo esc_attr($r['agent']); ?>"><span style="font-size:0.84rem"><?php echo esc_html($l[0]); ?><?php if ($l[1]): ?> <span style="color:var(--gh-ink-secondary);font-size:0.76rem">· <?php echo esc_html($l[1]); ?></span><?php endif; ?></span><span class="gh-meta"><?php echo esc_html($num($r['count'])); ?></span></div>
                        <?php endforeach; ?>
                    </div>
                </div>

                <p style="margin:0;display:flex;flex-wrap:wrap;gap:0.3rem 1rem">
                    <strong style="color:var(--gh-ink)">Cloudflare ne yaptı:</strong>
                    <?php foreach ($s['actions'] as $r): ?>
                        <span><?php echo esc_html(ghkale_cf_traffic_action_label($r['action'], $r['source'])); ?>: <?php echo esc_html($num($r['count'])); ?></span>
                    <?php endforeach; ?>
                </p>
            </div>
            <details class="gh-disc">
                <summary><?php echo wp_kses($chev, ghkale_cf_svg_allowed()); ?> Tüm tablolar ve yanıt kodları</summary>
                <div class="gh-prose" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1rem">
                    <table class="gh-table widefat"><thead><tr><th>IP</th><th>Ülke</th><th style="text-align:right">İstek</th></tr></thead><tbody>
                        <?php foreach ($s['ips'] as $r): ?><tr><td><code><?php echo esc_html($r['ip']); ?></code></td><td><?php echo esc_html($r['country']); ?></td><td style="text-align:right"><?php echo esc_html($num($r['count'])); ?></td></tr><?php endforeach; ?>
                    </tbody></table>
                    <table class="gh-table widefat"><thead><tr><th>Yol</th><th style="text-align:right">İstek</th></tr></thead><tbody>
                        <?php foreach ($s['paths'] as $r): ?><tr><td style="word-break:break-all"><code><?php echo esc_html($r['path']); ?></code></td><td style="text-align:right"><?php echo esc_html($num($r['count'])); ?></td></tr><?php endforeach; ?>
                    </tbody></table>
                    <table class="gh-table widefat"><thead><tr><th>User-Agent</th><th style="text-align:right">İstek</th></tr></thead><tbody>
                        <?php foreach ($s['agents'] as $r): ?><tr><td style="word-break:break-all;font-size:0.78rem"><?php echo esc_html($r['agent'] !== '' ? mb_strimwidth($r['agent'], 0, 140, '…') : '(boş)'); ?></td><td style="text-align:right"><?php echo esc_html($num($r['count'])); ?></td></tr><?php endforeach; ?>
                    </tbody></table>
                    <p style="margin:0">Yanıt kodları: <?php echo esc_html(implode(' · ', array_map(function ($r) { return $r['status'] . ': ' . number_format_i18n($r['count']); }, $s['statuses']))); ?></p>
                </div>
            </details>
        <?php endif; ?>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="padding:0 1.35rem 1.1rem">
            <?php wp_nonce_field('ghkale_cf_traffic_refresh'); ?>
            <input type="hidden" name="action" value="ghkale_cf_traffic_refresh">
            <button type="submit" class="button gh-b sm sec">Şimdi yenile</button>
        </form>
    </div>
    </div>
    <?php
}

add_action('admin_post_ghkale_cf_traffic_refresh', function () {
    if (!current_user_can('manage_options')) {
        wp_die('forbidden', 403);
    }
    check_admin_referer('ghkale_cf_traffic_refresh');
    ghkale_cf_traffic_summary(true);
    wp_safe_redirect(admin_url('admin.php?page=guvenhizi-cloudflare'));
    exit;
});
