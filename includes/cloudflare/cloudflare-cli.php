<?php
/**
 * `wp guvenhizi attack-mode <komut>` -- Saldırı Modu'nu SSH'tan yönetmek
 * için. Saldırı anında web sunucusunun PHP işçileri dolu olsa da PHP-CLI
 * onlardan bağımsız çalışır; WordPress paneli açılmazken çoğu zaman bu
 * yol çalışır (veritabanı da kilitlenmediyse).
 */

if (!defined('ABSPATH')) {
    exit;
}
if (!defined('WP_CLI') || !WP_CLI) {
    return;
}

class GHKALE_CF_Attack_CLI_Command {
    /**
     * Cloudflare'deki gerçek durumu gösterir (hazır mı, açık mı).
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi attack-mode status
     */
    public function status($args, $assoc_args) {
        $this->require_connection();
        $live = ghkale_cf_attack_live_status(true);
        ghkale_cf_attack_mode_sync($live);
        $label = array('on' => 'AÇIK', 'off' => 'hazır (kapalı)', 'missing' => 'kurulu değil', null => 'okunamadı');
        \WP_CLI::log('Veri merkezi doğrulaması: ' . $label[$live['waf']]);
        \WP_CLI::log('Ziyaretçi önbelleği:      ' . $label[$live['cache']]);
        $state = ghkale_cf_attack_mode_state();
        if (!empty($state['on_at'])) {
            \WP_CLI::log('Açılış: ' . wp_date('d.m.Y H:i', $state['on_at']) . ' — otomatik kapanma: ' . wp_date('d.m.Y H:i', $state['on_at'] + GHKALE_CF_ATTACK_DURATION));
        }
    }

    /**
     * Saldırı Modu'nu açar (24 saat sonra kendiliğinden kapanır).
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi attack-mode on
     */
    public function on($args, $assoc_args) {
        $this->require_connection();
        $r = ghkale_cf_attack_mode_enable();
        if (!$r['ok']) {
            \WP_CLI::error($r['error']);
        }
        if (!$r['waf'] || !$r['cache']) {
            \WP_CLI::warning('Kısmen açıldı — veri merkezi doğrulaması: ' . ($r['waf'] ? 'kuruldu' : 'kurulamadı') . ', ziyaretçi önbelleği: ' . ($r['cache'] ? 'kuruldu' : 'kurulamadı'));
            return;
        }
        \WP_CLI::success('Saldırı Modu açıldı. 24 saat sonra kendiliğinden kapanacak.');
    }

    /**
     * Saldırı Modu'nu kapatır. Hazırlık varsa kurallar kapalı (hazır) duruma döner.
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi attack-mode off
     */
    public function off($args, $assoc_args) {
        $this->require_connection();
        $r = ghkale_cf_attack_mode_disable('wp-cli');
        if (!$r['ok']) {
            \WP_CLI::error($r['error']);
        }
        \WP_CLI::success(ghkale_cf_attack_is_prepared() ? 'Kapatıldı; kurallar hazır (kapalı) bekliyor.' : 'Kapatıldı; kurallar Cloudflare\'den kaldırıldı.');
    }

    /**
     * Kuralları Cloudflare'e kapalı olarak önceden kurar.
     *
     * ## EXAMPLES
     *
     *     wp guvenhizi attack-mode prepare
     */
    public function prepare($args, $assoc_args) {
        $this->require_connection();
        $r = ghkale_cf_attack_mode_prepare();
        if (!$r['ok']) {
            \WP_CLI::error($r['error']);
        }
        \WP_CLI::success('Kurallar Cloudflare\'e kapalı olarak kuruldu. Saldırı anında Cloudflare panelinden açılabilir.');
    }

    private function require_connection() {
        if (!ghkale_cf_connected() || ghkale_cf_token_broken()) {
            \WP_CLI::error('Cloudflare bağlı değil (SiteHızı Kale → Cloudflare sayfasından token girilmeli).');
        }
    }
}

\WP_CLI::add_command('guvenhizi attack-mode', 'GHKALE_CF_Attack_CLI_Command');
