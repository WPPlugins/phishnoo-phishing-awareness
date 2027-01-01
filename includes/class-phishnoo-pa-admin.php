<?php
/**
 * Admin screens: settings page, checker, help panel and dashboard widget.
 *
 * @package Phishnoo_Phishing_Awareness
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers and renders the admin UI.
 */
class Phishnoo_PA_Admin {

	const PAGE_SLUG   = 'phishnoo-phishing-awareness';
	const SETTINGS    = 'phishnoo_pa_settings';
	const CAPABILITY  = 'manage_options';

	/**
	 * Result of the checker for the current request.
	 *
	 * @var array|null
	 */
	private static $check_result = null;

	/**
	 * Text that was checked in the current request.
	 *
	 * @var string
	 */
	private static $check_input = '';

	/**
	 * Notice to show on the settings page: array( type, text ).
	 *
	 * @var array|null
	 */
	private static $notice = null;

	/**
	 * Hook everything up.
	 */
	public static function init() {
		if ( ! is_admin() ) {
			return;
		}
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'handle_post' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'wp_dashboard_setup', array( __CLASS__, 'dashboard_widget' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( PHISHNOO_PA_FILE ), array( __CLASS__, 'action_links' ) );
	}

	/**
	 * Settings.
	 *
	 * @return array
	 */
	public static function settings() {
		$defaults = array( 'api_key' => '' );
		$saved    = get_option( self::SETTINGS, array() );
		return wp_parse_args( is_array( $saved ) ? $saved : array(), $defaults );
	}

	/**
	 * Add the settings page.
	 */
	public static function menu() {
		add_options_page(
			__( 'Phishnoo Phishing Awareness', 'phishnoo-phishing-awareness' ),
			__( 'Phishnoo Awareness', 'phishnoo-phishing-awareness' ),
			self::CAPABILITY,
			self::PAGE_SLUG,
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Settings link on the Plugins screen.
	 *
	 * @param array $links Existing links.
	 * @return array
	 */
	public static function action_links( $links ) {
		$url = admin_url( 'options-general.php?page=' . self::PAGE_SLUG );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'phishnoo-phishing-awareness' ) . '</a>' );
		return $links;
	}

	/**
	 * Load the small stylesheet on our screens only.
	 *
	 * @param string $hook Current admin page.
	 */
	public static function assets( $hook ) {
		if ( 'settings_page_' . self::PAGE_SLUG === $hook || 'index.php' === $hook ) {
			wp_enqueue_style( 'phishnoo-pa-admin', PHISHNOO_PA_URL . 'assets/admin.css', array(), PHISHNOO_PA_VERSION );
		}
	}

	/**
	 * Handle form submissions on our settings page.
	 */
	public static function handle_post() {
		if ( ! isset( $_POST['phishnoo_pa_action'] ) ) {
			return;
		}
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'phishnoo-phishing-awareness' ), 403 );
		}

		$action = sanitize_key( wp_unslash( $_POST['phishnoo_pa_action'] ) );
		check_admin_referer( 'phishnoo_pa_' . $action );

		switch ( $action ) {
			case 'check':
				// Keep HTML anchor markup so a mismatch between visible link text and target can be detected.
				// The text is analysed locally, never stored, and always escaped again on output.
				$raw = isset( $_POST['phishnoo_pa_text'] ) ? wp_check_invalid_utf8( wp_unslash( $_POST['phishnoo_pa_text'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
				$raw = (string) preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $raw );
				if ( function_exists( 'mb_substr' ) ) {
					$raw = mb_substr( $raw, 0, Phishnoo_PA_Checker::MAX_LENGTH );
				} else {
					$raw = substr( $raw, 0, Phishnoo_PA_Checker::MAX_LENGTH );
				}
				self::$check_input = $raw;
				if ( '' === trim( $raw ) ) {
					self::$notice = array( 'warning', __( 'Paste a link or message text to check.', 'phishnoo-phishing-awareness' ) );
				} else {
					self::$check_result = Phishnoo_PA_Checker::analyse( $raw );
				}
				break;

			case 'save_key':
				$settings = self::settings();
				$remove   = ! empty( $_POST['phishnoo_pa_remove_key'] );
				$new_key  = isset( $_POST['phishnoo_pa_api_key'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['phishnoo_pa_api_key'] ) ) ) : '';
				if ( $remove ) {
					$settings['api_key'] = '';
					update_option( self::SETTINGS, $settings, false );
					delete_option( Phishnoo_PA_Sandbox::CACHE_KEY );
					self::$notice = array( 'success', __( 'The sandbox key was removed.', 'phishnoo-phishing-awareness' ) );
				} elseif ( '' !== $new_key ) {
					if ( strlen( $new_key ) > 200 || ! preg_match( '/^[A-Za-z0-9_\-]+$/', $new_key ) ) {
						self::$notice = array( 'error', __( 'That does not look like a sandbox key. Keys contain only letters, numbers, hyphens and underscores.', 'phishnoo-phishing-awareness' ) );
					} else {
						$settings['api_key'] = $new_key;
						update_option( self::SETTINGS, $settings, false );
						self::$notice = array( 'success', __( 'The sandbox key was saved. Use "Load data with saved key" to fetch the sample data.', 'phishnoo-phishing-awareness' ) );
					}
				} else {
					self::$notice = array( 'info', __( 'No changes were made.', 'phishnoo-phishing-awareness' ) );
				}
				break;

			case 'load_demo':
				$result = Phishnoo_PA_Sandbox::fetch_demo();
				if ( is_wp_error( $result ) ) {
					self::$notice = array( 'error', $result->get_error_message() );
				} else {
					Phishnoo_PA_Sandbox::store( $result );
					self::$notice = array( 'success', __( 'Sample data loaded from the keyless Phishnoo Sandbox demo.', 'phishnoo-phishing-awareness' ) );
				}
				break;

			case 'load_key':
				$settings = self::settings();
				$result   = Phishnoo_PA_Sandbox::fetch_with_key( $settings['api_key'] );
				if ( is_wp_error( $result ) ) {
					self::$notice = array( 'error', $result->get_error_message() );
				} else {
					Phishnoo_PA_Sandbox::store( $result );
					self::$notice = array( 'success', __( 'Sample data loaded from the Phishnoo Sandbox with the saved key.', 'phishnoo-phishing-awareness' ) );
				}
				break;

			case 'clear_data':
				delete_option( Phishnoo_PA_Sandbox::CACHE_KEY );
				self::$notice = array( 'success', __( 'The stored sample data was cleared.', 'phishnoo-phishing-awareness' ) );
				break;
		}
	}

	/**
	 * Render the settings page.
	 */
	public static function render_page() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}
		$settings = self::settings();
		$has_key  = '' !== $settings['api_key'];
		$cached   = Phishnoo_PA_Sandbox::cached();
		?>
		<div class="wrap phishnoo-pa">
			<h1><?php esc_html_e( 'Phishnoo Phishing Awareness', 'phishnoo-phishing-awareness' ); ?></h1>
			<?php self::render_notice(); ?>

			<div class="phishnoo-pa-grid">
				<div class="phishnoo-pa-main">
					<section class="phishnoo-pa-card" id="phishnoo-pa-checker">
						<h2><?php esc_html_e( 'Check a suspicious link or message', 'phishnoo-phishing-awareness' ); ?></h2>
						<p><?php esc_html_e( 'Paste a link or the text of a suspicious email or message. The check runs on this website only: the text is not sent to Phishnoo or anyone else, and links are never opened.', 'phishnoo-phishing-awareness' ); ?></p>
						<form method="post" action="">
							<?php wp_nonce_field( 'phishnoo_pa_check' ); ?>
							<input type="hidden" name="phishnoo_pa_action" value="check" />
							<label for="phishnoo_pa_text" class="screen-reader-text"><?php esc_html_e( 'Link or message text', 'phishnoo-phishing-awareness' ); ?></label>
							<textarea id="phishnoo_pa_text" name="phishnoo_pa_text" rows="7" class="large-text code" maxlength="<?php echo esc_attr( (string) Phishnoo_PA_Checker::MAX_LENGTH ); ?>"><?php echo esc_textarea( self::$check_input ); ?></textarea>
							<?php submit_button( __( 'Check for warning signs', 'phishnoo-phishing-awareness' ), 'primary', 'submit', false ); ?>
						</form>
						<?php self::render_check_result(); ?>
					</section>

					<section class="phishnoo-pa-card" id="phishnoo-pa-sandbox">
						<h2><?php esc_html_e( 'Phishnoo Sandbox: Human Firewall Score and Deep Reporting sample', 'phishnoo-phishing-awareness' ); ?></h2>
						<p><?php esc_html_e( 'The Phishnoo Sandbox is a free developer service that returns synthetic data from a fictional demo company. It is not connected to real Phishnoo customer accounts. Nothing is requested until you press one of the buttons below.', 'phishnoo-phishing-awareness' ); ?></p>

						<form method="post" action="" class="phishnoo-pa-inline">
							<?php wp_nonce_field( 'phishnoo_pa_load_demo' ); ?>
							<input type="hidden" name="phishnoo_pa_action" value="load_demo" />
							<?php submit_button( __( 'Load keyless demo data', 'phishnoo-phishing-awareness' ), 'secondary', 'submit', false ); ?>
						</form>

						<h3><?php esc_html_e( 'Optional sandbox key', 'phishnoo-phishing-awareness' ); ?></h3>
						<p>
							<?php esc_html_e( 'With a sandbox key the plugin also reads the demo company details and the latest example threat reports.', 'phishnoo-phishing-awareness' ); ?>
							<?php
							printf(
								/* translators: %s: link to the support page. */
								esc_html__( 'Sandbox keys are issued on request via the %s.', 'phishnoo-phishing-awareness' ),
								'<a href="https://api.phishnoo.nl/support" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Phishnoo Sandbox support page', 'phishnoo-phishing-awareness' ) . '</a>'
							);
							?>
						</p>
						<form method="post" action="">
							<?php wp_nonce_field( 'phishnoo_pa_save_key' ); ?>
							<input type="hidden" name="phishnoo_pa_action" value="save_key" />
							<table class="form-table" role="presentation">
								<tr>
									<th scope="row"><label for="phishnoo_pa_api_key"><?php esc_html_e( 'Sandbox API key', 'phishnoo-phishing-awareness' ); ?></label></th>
									<td>
										<input type="password" id="phishnoo_pa_api_key" name="phishnoo_pa_api_key" class="regular-text" value="" autocomplete="new-password" />
										<?php if ( $has_key ) : ?>
											<p class="description"><?php esc_html_e( 'A key is saved. Leave this field empty to keep it, or enter a new key to replace it.', 'phishnoo-phishing-awareness' ); ?></p>
											<label><input type="checkbox" name="phishnoo_pa_remove_key" value="1" /> <?php esc_html_e( 'Remove the saved key', 'phishnoo-phishing-awareness' ); ?></label>
										<?php else : ?>
											<p class="description"><?php esc_html_e( 'No key saved. The keyless demo works without one.', 'phishnoo-phishing-awareness' ); ?></p>
										<?php endif; ?>
									</td>
								</tr>
							</table>
							<?php submit_button( __( 'Save key', 'phishnoo-phishing-awareness' ), 'secondary', 'submit', false ); ?>
						</form>
						<?php if ( $has_key ) : ?>
							<form method="post" action="" class="phishnoo-pa-inline">
								<?php wp_nonce_field( 'phishnoo_pa_load_key' ); ?>
								<input type="hidden" name="phishnoo_pa_action" value="load_key" />
								<?php submit_button( __( 'Load data with saved key', 'phishnoo-phishing-awareness' ), 'secondary', 'submit', false ); ?>
							</form>
						<?php endif; ?>

						<?php if ( $cached ) : ?>
							<?php self::render_sandbox_data( $cached, false ); ?>
							<form method="post" action="" class="phishnoo-pa-inline">
								<?php wp_nonce_field( 'phishnoo_pa_clear_data' ); ?>
								<input type="hidden" name="phishnoo_pa_action" value="clear_data" />
								<?php submit_button( __( 'Clear stored sample data', 'phishnoo-phishing-awareness' ), 'link-delete', 'submit', false ); ?>
							</form>
						<?php endif; ?>
					</section>
				</div>

				<aside class="phishnoo-pa-side">
					<?php self::render_help_panel(); ?>
				</aside>
			</div>
		</div>
		<?php
	}

	/**
	 * Show the notice from the current request.
	 */
	private static function render_notice() {
		if ( null === self::$notice ) {
			return;
		}
		printf(
			'<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>',
			esc_attr( self::$notice[0] ),
			esc_html( self::$notice[1] )
		);
	}

	/**
	 * Show checker results.
	 */
	private static function render_check_result() {
		if ( null === self::$check_result ) {
			return;
		}
		$r = self::$check_result;
		$labels = array(
			'none'   => __( 'No common warning signs found', 'phishnoo-phishing-awareness' ),
			'low'    => __( 'A few minor warning signs found', 'phishnoo-phishing-awareness' ),
			'medium' => __( 'Warning signs found: review carefully', 'phishnoo-phishing-awareness' ),
			'high'   => __( 'Strong warning signs found: treat as suspicious', 'phishnoo-phishing-awareness' ),
		);
		?>
		<div class="phishnoo-pa-result phishnoo-pa-level-<?php echo esc_attr( $r['level'] ); ?>" role="status">
			<h3><?php echo esc_html( $labels[ $r['level'] ] ); ?></h3>
			<?php if ( ! empty( $r['links'] ) ) : ?>
				<p><strong><?php esc_html_e( 'Links found:', 'phishnoo-phishing-awareness' ); ?></strong></p>
				<ul class="phishnoo-pa-links">
					<?php foreach ( $r['links'] as $link ) : ?>
						<li><code><?php echo esc_html( $link ); ?></code></li>
					<?php endforeach; ?>
				</ul>
			<?php else : ?>
				<p><?php esc_html_e( 'No links were found in the text.', 'phishnoo-phishing-awareness' ); ?></p>
			<?php endif; ?>
			<?php if ( ! empty( $r['findings'] ) ) : ?>
				<ul class="phishnoo-pa-findings">
					<?php foreach ( $r['findings'] as $f ) : ?>
						<li class="phishnoo-pa-finding-<?php echo esc_attr( $f['level'] ); ?>"><?php echo esc_html( $f['text'] ); ?></li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>
			<p class="description"><?php esc_html_e( 'This is a checklist of common warning signs, not a verdict. A message without warning signs can still be phishing, and a message with warning signs can be legitimate. If in doubt, report it to your IT or security team.', 'phishnoo-phishing-awareness' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Show stored sandbox data.
	 *
	 * @param array $d       Normalised data.
	 * @param bool  $compact Compact layout for the dashboard widget.
	 */
	private static function render_sandbox_data( $d, $compact ) {
		$score = isset( $d['human_firewall_score'] ) && null !== $d['human_firewall_score'] ? (int) $d['human_firewall_score'] : null;
		$max   = ! empty( $d['scale_max'] ) ? (int) $d['scale_max'] : 100;
		?>
		<div class="phishnoo-pa-sandbox-data">
			<p class="phishnoo-pa-score">
				<span class="phishnoo-pa-score-label"><?php esc_html_e( 'Human Firewall Score', 'phishnoo-phishing-awareness' ); ?></span>
				<span class="phishnoo-pa-score-value"><?php echo null === $score ? esc_html__( 'n/a', 'phishnoo-phishing-awareness' ) : esc_html( $score . ' / ' . $max ); ?></span>
			</p>
			<p class="description">
				<?php esc_html_e( 'Deep Reporting summary:', 'phishnoo-phishing-awareness' ); ?>
				<?php
				if ( ! empty( $d['measures'] ) ) {
					/* translators: %s: what the Human Firewall Score measures. */
					echo esc_html( sprintf( __( 'the Human Firewall Score measures %s.', 'phishnoo-phishing-awareness' ), $d['measures'] ) );
				} else {
					esc_html_e( 'the Human Firewall Score is the flagship metric of Deep Reporting.', 'phishnoo-phishing-awareness' );
				}
				?>
			</p>
			<?php if ( ! empty( $d['company'] ) ) : ?>
				<p><?php
				/* translators: %s: demo company name. */
				echo esc_html( sprintf( __( 'Demo company: %s', 'phishnoo-phishing-awareness' ), $d['company'] ) );
				?></p>
			<?php endif; ?>

			<?php if ( ! $compact && ! empty( $d['campaigns'] ) ) : ?>
				<h4><?php esc_html_e( 'Example phishing exercise', 'phishnoo-phishing-awareness' ); ?></h4>
				<table class="widefat striped">
					<thead><tr>
						<th><?php esc_html_e( 'Exercise', 'phishnoo-phishing-awareness' ); ?></th>
						<th><?php esc_html_e( 'Recipients', 'phishnoo-phishing-awareness' ); ?></th>
						<th><?php esc_html_e( 'Reported', 'phishnoo-phishing-awareness' ); ?></th>
						<th><?php esc_html_e( 'Clicked', 'phishnoo-phishing-awareness' ); ?></th>
					</tr></thead>
					<tbody>
					<?php foreach ( $d['campaigns'] as $c ) : ?>
						<tr>
							<td><?php echo esc_html( $c['name'] ); ?></td>
							<td><?php echo esc_html( (string) $c['recipients'] ); ?></td>
							<td><?php echo esc_html( (string) $c['reported'] ); ?></td>
							<td><?php echo esc_html( (string) $c['clicked'] ); ?></td>
						</tr>
					<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<?php if ( isset( $d['assigned'], $d['completed'] ) && null !== $d['assigned'] && null !== $d['completed'] ) : ?>
				<p><?php
				echo esc_html(
					sprintf(
						/* translators: 1: completed training count, 2: assigned training count. */
						__( 'Training progress: %1$d of %2$d assigned modules completed.', 'phishnoo-phishing-awareness' ),
						(int) $d['completed'],
						(int) $d['assigned']
					)
				);
				?></p>
			<?php endif; ?>

			<?php if ( ! $compact && ! empty( $d['threats'] ) ) : ?>
				<h4><?php esc_html_e( 'Latest example threat reports', 'phishnoo-phishing-awareness' ); ?></h4>
				<ul>
					<?php foreach ( $d['threats'] as $t ) : ?>
						<li>
							<?php echo esc_html( $t['title'] ); ?>
							<?php if ( ! empty( $t['url'] ) ) : ?>
								<code><?php echo esc_html( $t['url'] ); ?></code>
							<?php endif; ?>
						</li>
					<?php endforeach; ?>
				</ul>
			<?php endif; ?>

			<p class="description">
				<?php
				$when = ! empty( $d['fetched_at'] ) ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $d['fetched_at'] ) : '';
				if ( isset( $d['source'] ) && 'key' === $d['source'] ) {
					/* translators: %s: date and time. */
					echo esc_html( sprintf( __( 'Synthetic sandbox data loaded with the saved key on %s.', 'phishnoo-phishing-awareness' ), $when ) );
				} else {
					/* translators: %s: date and time. */
					echo esc_html( sprintf( __( 'Synthetic sandbox data loaded from the keyless demo on %s.', 'phishnoo-phishing-awareness' ), $when ) );
				}
				?>
			</p>
		</div>
		<?php
	}

	/**
	 * Help panel: how to spot and report phishing.
	 */
	private static function render_help_panel() {
		?>
		<section class="phishnoo-pa-card" id="phishnoo-pa-help">
			<h2><?php esc_html_e( 'How to spot and report phishing', 'phishnoo-phishing-awareness' ); ?></h2>
			<h3><?php esc_html_e( 'Spotting it', 'phishnoo-phishing-awareness' ); ?></h3>
			<ul>
				<li><?php esc_html_e( 'Slow down when a message pushes you to act quickly, threatens consequences or promises a reward.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'Check the sender address and the real link destination, not just the display name or button text.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'Be wary of unexpected requests for passwords, one-time codes, payments or changes to bank details.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'Look for small differences in domain names, extra subdomains, or links that hide the destination behind a shortener.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'Treat unexpected attachments and requests to enable macros as suspicious.', 'phishnoo-phishing-awareness' ); ?></li>
			</ul>
			<h3><?php esc_html_e( 'If you are unsure', 'phishnoo-phishing-awareness' ); ?></h3>
			<ul>
				<li><?php esc_html_e( 'Do not click links, open attachments or reply. Contact the organisation through a known website, app or phone number.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'For requests from a colleague or manager, confirm through a separate channel you already trust.', 'phishnoo-phishing-awareness' ); ?></li>
			</ul>
			<h3><?php esc_html_e( 'Reporting it', 'phishnoo-phishing-awareness' ); ?></h3>
			<ul>
				<li><?php esc_html_e( 'Report suspicious messages to your IT or security team using your organisation\'s reporting process.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'If you clicked a link or entered details, tell your IT or security team straight away and change the affected password.', 'phishnoo-phishing-awareness' ); ?></li>
				<li><?php esc_html_e( 'Reporting quickly helps protect colleagues who received the same message.', 'phishnoo-phishing-awareness' ); ?></li>
			</ul>
			<p class="description">
				<?php
				printf(
					/* translators: %s: link to phishnoo.com. */
					esc_html__( 'This plugin is made by Phishnoo, a phishing awareness and training platform. Learn more at %s.', 'phishnoo-phishing-awareness' ),
					'<a href="https://phishnoo.com/" target="_blank" rel="noopener noreferrer">phishnoo.com</a>'
				);
				?>
			</p>
		</section>
		<?php
	}

	/**
	 * Register the dashboard widget.
	 */
	public static function dashboard_widget() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}
		wp_add_dashboard_widget(
			'phishnoo_pa_dashboard',
			__( 'Phishnoo Phishing Awareness', 'phishnoo-phishing-awareness' ),
			array( __CLASS__, 'render_dashboard_widget' )
		);
	}

	/**
	 * Render the dashboard widget.
	 */
	public static function render_dashboard_widget() {
		$tips = array(
			__( 'Hover over a link before you click to see where it really goes.', 'phishnoo-phishing-awareness' ),
			__( 'Urgency is a warning sign: take a moment before acting on a message that pressures you.', 'phishnoo-phishing-awareness' ),
			__( 'Never share passwords or one-time codes because a message asks for them.', 'phishnoo-phishing-awareness' ),
			__( 'Confirm payment or bank-detail changes through a phone number you already know.', 'phishnoo-phishing-awareness' ),
			__( 'Reporting a suspicious message quickly helps protect your colleagues.', 'phishnoo-phishing-awareness' ),
			__( 'A familiar display name does not prove who sent a message. Check the sender address.', 'phishnoo-phishing-awareness' ),
			__( 'Unexpected attachments and requests to enable macros deserve extra care.', 'phishnoo-phishing-awareness' ),
		);
		$tip    = $tips[ (int) gmdate( 'z' ) % count( $tips ) ];
		$cached = Phishnoo_PA_Sandbox::cached();
		$url    = admin_url( 'options-general.php?page=' . self::PAGE_SLUG );
		?>
		<div class="phishnoo-pa phishnoo-pa-widget">
			<p><strong><?php esc_html_e( 'Tip of the day:', 'phishnoo-phishing-awareness' ); ?></strong> <?php echo esc_html( $tip ); ?></p>
			<?php if ( $cached ) : ?>
				<?php self::render_sandbox_data( $cached, true ); ?>
			<?php endif; ?>
			<p>
				<a class="button button-secondary" href="<?php echo esc_url( $url . '#phishnoo-pa-checker' ); ?>"><?php esc_html_e( 'Check a suspicious link or message', 'phishnoo-phishing-awareness' ); ?></a>
				<a href="<?php echo esc_url( $url . '#phishnoo-pa-help' ); ?>"><?php esc_html_e( 'How to spot and report phishing', 'phishnoo-phishing-awareness' ); ?></a>
			</p>
		</div>
		<?php
	}
}
