<?php
/**
 * Plugin Name:       Phishnoo Phishing Awareness
 * Plugin URI:        https://api.phishnoo.nl/docs/wordpress/
 * Description:       Phishing awareness for your WordPress admin team: a local checker for suspicious links and message text, a short guide on spotting and reporting phishing, a dashboard widget, and an optional view of sample Human Firewall Score data from the Phishnoo Sandbox.
 * Version:           1.0.1
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Eva
 * Author URI:        https://phishnoo.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       phishnoo-phishing-awareness
 *
 * @package Phishnoo_Phishing_Awareness
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'PHISHNOO_PA_VERSION', '1.0.1' );
define( 'PHISHNOO_PA_FILE', __FILE__ );
define( 'PHISHNOO_PA_DIR', plugin_dir_path( __FILE__ ) );
define( 'PHISHNOO_PA_URL', plugin_dir_url( __FILE__ ) );

require_once PHISHNOO_PA_DIR . 'includes/class-phishnoo-pa-checker.php';
require_once PHISHNOO_PA_DIR . 'includes/class-phishnoo-pa-sandbox.php';
require_once PHISHNOO_PA_DIR . 'includes/class-phishnoo-pa-admin.php';

/**
 * Remove stored options when the plugin is uninstalled.
 */
function phishnoo_pa_uninstall() {
	delete_option( 'phishnoo_pa_settings' );
	delete_option( 'phishnoo_pa_sandbox_cache' );
}
register_uninstall_hook( __FILE__, 'phishnoo_pa_uninstall' );

add_action( 'plugins_loaded', array( 'Phishnoo_PA_Admin', 'init' ) );
