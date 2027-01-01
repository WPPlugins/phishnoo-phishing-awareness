<?php
/**
 * Optional read-only access to the Phishnoo Sandbox (synthetic demo data).
 *
 * Requests are only made when an administrator explicitly asks for them.
 *
 * @package Phishnoo_Phishing_Awareness
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Talks to the documented Phishnoo Sandbox endpoints.
 */
class Phishnoo_PA_Sandbox {

	const REST_BASE = 'https://api.phishnoo.nl/v1';
	const DEMO_MCP  = 'https://api.phishnoo.nl/mcp/chatgpt';
	const CACHE_KEY = 'phishnoo_pa_sandbox_cache';

	/**
	 * Load the keyless demo data through the public demo MCP endpoint.
	 *
	 * @return array|WP_Error Normalised data or error.
	 */
	public static function fetch_demo() {
		$data = array();
		foreach ( array( 'get_scores', 'get_campaigns', 'get_progress' ) as $i => $tool ) {
			$response = wp_remote_post(
				self::DEMO_MCP,
				array(
					'timeout'    => 15,
					'user-agent' => 'Phishnoo-Phishing-Awareness/' . PHISHNOO_PA_VERSION . '; ' . home_url( '/' ),
					'headers'    => array(
						'Content-Type' => 'application/json',
						'Accept'       => 'application/json',
					),
					'body'       => wp_json_encode(
						array(
							'jsonrpc' => '2.0',
							'id'      => $i + 1,
							'method'  => 'tools/call',
							'params'  => array(
								'name'      => $tool,
								'arguments' => new stdClass(),
							),
						)
					),
				)
			);
			$body = self::decode( $response );
			if ( is_wp_error( $body ) ) {
				return $body;
			}
			if ( empty( $body['result']['structuredContent'] ) || ! is_array( $body['result']['structuredContent'] ) ) {
				return new WP_Error( 'phishnoo_pa_unexpected', __( 'The Phishnoo Sandbox returned an unexpected response. Please try again later.', 'phishnoo-phishing-awareness' ) );
			}
			$data[ $tool ] = $body['result']['structuredContent'];
		}

		return self::normalise( 'demo', $data['get_scores'], $data['get_campaigns'], $data['get_progress'], array(), '' );
	}

	/**
	 * Load data with a sandbox key through the REST API.
	 *
	 * @param string $key Sandbox bearer key.
	 * @return array|WP_Error Normalised data or error.
	 */
	public static function fetch_with_key( $key ) {
		$key = trim( (string) $key );
		if ( '' === $key ) {
			return new WP_Error( 'phishnoo_pa_no_key', __( 'No sandbox key is saved. Enter a key in the settings, or load the keyless demo instead.', 'phishnoo-phishing-awareness' ) );
		}

		$results = array();
		foreach ( array( 'me', 'scores', 'campaigns', 'progress', 'threats' ) as $route ) {
			$response = wp_remote_get(
				self::REST_BASE . '/' . $route,
				array(
					'timeout'    => 15,
					'user-agent' => 'Phishnoo-Phishing-Awareness/' . PHISHNOO_PA_VERSION . '; ' . home_url( '/' ),
					'headers'    => array(
						'Authorization' => 'Bearer ' . $key,
						'Accept'        => 'application/json',
					),
				)
			);
			$body = self::decode( $response );
			if ( is_wp_error( $body ) ) {
				return $body;
			}
			$results[ $route ] = $body;
		}

		$company = isset( $results['me']['company'] ) && is_string( $results['me']['company'] ) ? $results['me']['company'] : '';
		$threats = isset( $results['threats']['threats'] ) && is_array( $results['threats']['threats'] ) ? $results['threats']['threats'] : array();

		return self::normalise( 'key', $results['scores'], $results['campaigns'], $results['progress'], $threats, $company );
	}

	/**
	 * Decode an HTTP response and map errors to readable messages.
	 *
	 * @param array|WP_Error $response Response from wp_remote_*.
	 * @return array|WP_Error
	 */
	private static function decode( $response ) {
		if ( is_wp_error( $response ) ) {
			return new WP_Error(
				'phishnoo_pa_http',
				sprintf(
					/* translators: %s: error message from WordPress. */
					__( 'Could not reach the Phishnoo Sandbox: %s', 'phishnoo-phishing-awareness' ),
					$response->get_error_message()
				)
			);
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( 401 === $code || 403 === $code ) {
			return new WP_Error( 'phishnoo_pa_unauthorised', __( 'The Phishnoo Sandbox did not accept the saved key. Check the key in the settings.', 'phishnoo-phishing-awareness' ) );
		}
		if ( 429 === $code ) {
			return new WP_Error( 'phishnoo_pa_rate_limited', __( 'The Phishnoo Sandbox request limit was reached. Please wait a minute and try again.', 'phishnoo-phishing-awareness' ) );
		}
		if ( 200 !== $code ) {
			return new WP_Error(
				'phishnoo_pa_status',
				sprintf(
					/* translators: %d: HTTP status code. */
					__( 'The Phishnoo Sandbox answered with HTTP status %d. Please try again later.', 'phishnoo-phishing-awareness' ),
					$code
				)
			);
		}
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) ) {
			return new WP_Error( 'phishnoo_pa_unexpected', __( 'The Phishnoo Sandbox returned an unexpected response. Please try again later.', 'phishnoo-phishing-awareness' ) );
		}
		return $body;
	}

	/**
	 * Reduce API data to the fields the plugin displays.
	 *
	 * @param string $source    'demo' or 'key'.
	 * @param array  $scores    Scores payload.
	 * @param array  $campaigns Campaigns payload.
	 * @param array  $progress  Progress payload.
	 * @param array  $threats   Threat reports.
	 * @param string $company   Company name.
	 * @return array
	 */
	private static function normalise( $source, $scores, $campaigns, $progress, $threats, $company ) {
		$clean_campaigns = array();
		if ( isset( $campaigns['campaigns'] ) && is_array( $campaigns['campaigns'] ) ) {
			foreach ( array_slice( $campaigns['campaigns'], 0, 10 ) as $c ) {
				if ( ! is_array( $c ) ) {
					continue;
				}
				$clean_campaigns[] = array(
					'name'       => isset( $c['name'] ) ? sanitize_text_field( (string) $c['name'] ) : '',
					'recipients' => isset( $c['recipients'] ) ? absint( $c['recipients'] ) : 0,
					'reported'   => isset( $c['reported'] ) ? absint( $c['reported'] ) : 0,
					'clicked'    => isset( $c['clicked'] ) ? absint( $c['clicked'] ) : 0,
				);
			}
		}

		$clean_threats = array();
		foreach ( array_slice( $threats, 0, 10 ) as $t ) {
			if ( ! is_array( $t ) ) {
				continue;
			}
			$url = isset( $t['url'] ) && is_string( $t['url'] ) ? esc_url_raw( $t['url'], array( 'http', 'https' ) ) : '';
			$clean_threats[] = array(
				'title'      => isset( $t['title'] ) ? sanitize_text_field( (string) $t['title'] ) : '',
				'url'        => $url,
				'created_at' => isset( $t['created_at'] ) ? sanitize_text_field( (string) $t['created_at'] ) : '',
			);
		}

		$measures = '';
		if ( isset( $scores['deep_reporting']['measures'] ) && is_string( $scores['deep_reporting']['measures'] ) ) {
			$measures = sanitize_text_field( $scores['deep_reporting']['measures'] );
		}

		return array(
			'source'              => 'key' === $source ? 'key' : 'demo',
			'fetched_at'          => time(),
			'company'             => sanitize_text_field( $company ),
			'human_firewall_score' => isset( $scores['human_firewall_score'] ) ? absint( $scores['human_firewall_score'] ) : null,
			'scale_max'           => isset( $scores['scale_max'] ) ? absint( $scores['scale_max'] ) : 100,
			'measures'            => $measures,
			'campaigns'           => $clean_campaigns,
			'assigned'            => isset( $progress['assigned'] ) ? absint( $progress['assigned'] ) : null,
			'completed'           => isset( $progress['completed'] ) ? absint( $progress['completed'] ) : null,
			'threats'             => $clean_threats,
		);
	}

	/**
	 * Store the latest result for display on the dashboard.
	 *
	 * @param array $data Normalised data.
	 */
	public static function store( $data ) {
		update_option( self::CACHE_KEY, $data, false );
	}

	/**
	 * Get the latest stored result.
	 *
	 * @return array|null
	 */
	public static function cached() {
		$data = get_option( self::CACHE_KEY );
		return is_array( $data ) ? $data : null;
	}
}
