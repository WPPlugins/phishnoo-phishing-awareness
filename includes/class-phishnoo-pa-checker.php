<?php
/**
 * Local checker for suspicious links and message text.
 *
 * Everything here runs on the WordPress server. Nothing is sent anywhere.
 *
 * @package Phishnoo_Phishing_Awareness
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Looks for common phishing warning signs in pasted text.
 */
class Phishnoo_PA_Checker {

	/**
	 * Maximum input length in characters.
	 */
	const MAX_LENGTH = 5000;

	/**
	 * Well-known link shortener hosts.
	 *
	 * @return string[]
	 */
	private static function shorteners() {
		return array( 'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'rb.gy', 'tiny.cc', 'lnkd.in' );
	}

	/**
	 * Words often used in phishing links.
	 *
	 * @return string[]
	 */
	private static function lure_words() {
		return array( 'login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'security', 'account', 'update', 'confirm', 'password', 'wallet', 'unlock', 'suspend', 'billing', 'invoice', 'payment', 'webmail', 'mfa', '2fa' );
	}

	/**
	 * Analyse pasted text.
	 *
	 * @param string $input Raw pasted text.
	 * @return array{findings: array<int, array{level: string, text: string}>, links: string[], score: int, level: string}
	 */
	public static function analyse( $input ) {
		$input    = (string) $input;
		$findings = array();
		$score    = 0;

		$links = self::extract_links( $input );
		foreach ( $links as $link ) {
			foreach ( self::check_link( $link ) as $finding ) {
				$findings[] = $finding;
				$score     += self::weight( $finding['level'] );
			}
		}

		foreach ( self::check_text( $input, $links ) as $finding ) {
			$findings[] = $finding;
			$score     += self::weight( $finding['level'] );
		}

		$has_high = in_array( 'high', wp_list_pluck( $findings, 'level' ), true );

		if ( empty( $findings ) ) {
			$level = 'none';
		} elseif ( $has_high ) {
			$level = 'high';
		} elseif ( $score >= 5 ) {
			$level = 'high';
		} elseif ( $score >= 2 ) {
			$level = 'medium';
		} else {
			$level = 'low';
		}

		return array(
			'findings' => $findings,
			'links'    => $links,
			'score'    => $score,
			'level'    => $level,
		);
	}

	/**
	 * Weight of a finding level.
	 *
	 * @param string $level Finding level.
	 * @return int
	 */
	private static function weight( $level ) {
		if ( 'high' === $level ) {
			return 3;
		}
		if ( 'medium' === $level ) {
			return 2;
		}
		return 1;
	}

	/**
	 * Extract links from text, including bare domains.
	 *
	 * @param string $input Text.
	 * @return string[]
	 */
	public static function extract_links( $input ) {
		$links = array();
		if ( preg_match_all( '~\b(?:https?://|ftp://)[^\s<>"\'\)\]]+~i', $input, $m ) ) {
			$links = $m[0];
		}
		if ( preg_match_all( '~\b(?:javascript|data|vbscript):[^\s<>"\']+~i', $input, $m2 ) ) {
			$links = array_merge( $links, $m2[0] );
		}
		// Bare domains such as "example.com/login" without a scheme.
		if ( preg_match_all( '~(?<![\w@./:-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d+)?(?:/[^\s<>"\'\)\]]*)?~i', $input, $m3 ) ) {
			foreach ( $m3[0] as $bare ) {
				$already = false;
				foreach ( $links as $existing ) {
					if ( false !== stripos( $existing, $bare ) ) {
						$already = true;
						break;
					}
				}
				if ( ! $already && ! preg_match( '/\.(?:png|jpe?g|gif|txt|pdf|docx?|xlsx?)$/i', $bare ) ) {
					$links[] = $bare;
				}
			}
		}
		$links = array_map(
			static function ( $l ) {
				return rtrim( $l, '.,;:!' );
			},
			$links
		);
		return array_values( array_unique( $links ) );
	}

	/**
	 * Check one link.
	 *
	 * @param string $link Link.
	 * @return array<int, array{level: string, text: string}>
	 */
	private static function check_link( $link ) {
		$out = array();

		if ( preg_match( '~^(javascript|data|vbscript):~i', $link, $scheme ) ) {
			$out[] = array(
				'level' => 'high',
				/* translators: %s: URI scheme such as javascript. */
				'text'  => sprintf( __( 'A "%s:" link can run code or hide content instead of opening a normal web page.', 'phishnoo-phishing-awareness' ), strtolower( $scheme[1] ) ),
			);
			return $out;
		}

		$normalised = preg_match( '~^[a-z][a-z0-9+.-]*://~i', $link ) ? $link : 'http://' . $link;
		$parts      = wp_parse_url( $normalised );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) ) {
			$out[] = array(
				'level' => 'low',
				/* translators: %s: the link as pasted. */
				'text'  => sprintf( __( 'The link "%s" could not be read as a normal web address.', 'phishnoo-phishing-awareness' ), $link ),
			);
			return $out;
		}

		$host = strtolower( $parts['host'] );
		$path = isset( $parts['path'] ) ? strtolower( $parts['path'] ) : '';
		$query = isset( $parts['query'] ) ? strtolower( $parts['query'] ) : '';

		if ( ! empty( $parts['user'] ) ) {
			$out[] = array(
				'level' => 'high',
				/* translators: 1: text before the @ sign, 2: the real host. */
				'text'  => sprintf( __( 'The link contains an "@" sign. Everything before it ("%1$s") is ignored by the browser; the link really goes to %2$s.', 'phishnoo-phishing-awareness' ), $parts['user'], $host ),
			);
		}

		if ( preg_match( '/^\d{1,3}(?:\.\d{1,3}){3}$/', $host ) || false !== strpos( $host, ':' ) || ( isset( $host[0] ) && '[' === $host[0] ) ) {
			$out[] = array(
				'level' => 'high',
				/* translators: %s: IP address. */
				'text'  => sprintf( __( 'The link uses a numeric IP address (%s) instead of a domain name. Legitimate services rarely do this in messages.', 'phishnoo-phishing-awareness' ), trim( $host, '[]' ) ),
			);
		}

		if ( false !== strpos( $host, 'xn--' ) ) {
			$out[] = array(
				'level' => 'high',
				/* translators: %s: host name. */
				'text'  => sprintf( __( 'The domain %s uses punycode (xn--), which can hide look-alike characters from other alphabets.', 'phishnoo-phishing-awareness' ), $host ),
			);
		} elseif ( preg_match( '/[^\x00-\x7F]/', $host ) ) {
			$out[] = array(
				'level' => 'medium',
				/* translators: %s: host name. */
				'text'  => sprintf( __( 'The domain %s contains non-Latin characters. Check that it is the domain you expect.', 'phishnoo-phishing-awareness' ), $host ),
			);
		}

		if ( in_array( preg_replace( '/^www\./', '', $host ), self::shorteners(), true ) ) {
			$out[] = array(
				'level' => 'medium',
				/* translators: %s: shortener host. */
				'text'  => sprintf( __( '%s is a link shortener, so the real destination is hidden until the link is opened.', 'phishnoo-phishing-awareness' ), $host ),
			);
		}

		$labels = explode( '.', $host );
		if ( count( $labels ) >= 5 ) {
			$out[] = array(
				'level' => 'medium',
				/* translators: 1: host name, 2: the registrable part of the domain. */
				'text'  => sprintf( __( 'The host %1$s has many subdomains. The site that is actually visited is the last part, %2$s.', 'phishnoo-phishing-awareness' ), $host, implode( '.', array_slice( $labels, -2 ) ) ),
			);
		}

		if ( substr_count( $host, '-' ) >= 3 ) {
			$out[] = array(
				'level' => 'low',
				/* translators: %s: host name. */
				'text'  => sprintf( __( 'The domain %s contains several hyphens, which is common in look-alike domains.', 'phishnoo-phishing-awareness' ), $host ),
			);
		}

		$haystack = $host . ' ' . $path;
		$hits     = array();
		foreach ( self::lure_words() as $word ) {
			if ( false !== strpos( $haystack, $word ) ) {
				$hits[] = $word;
			}
		}
		if ( ! empty( $hits ) ) {
			$out[] = array(
				'level' => 'low',
				/* translators: 1: host name, 2: comma-separated words. */
				'text'  => sprintf( __( 'The link %1$s contains words often used to lure people to fake sign-in pages: %2$s.', 'phishnoo-phishing-awareness' ), $host, implode( ', ', array_unique( $hits ) ) ),
			);
		}

		if ( preg_match( '~(?:redirect|url|next|target|dest|continue|return)=https?(?:%3a|:)~i', $query ) ) {
			$out[] = array(
				'level' => 'medium',
				/* translators: %s: host name. */
				'text'  => sprintf( __( 'The link on %s forwards to another address given in its parameters, which can disguise the final destination.', 'phishnoo-phishing-awareness' ), $host ),
			);
		}

		if ( preg_match( '~\.(?:exe|scr|js|vbs|bat|cmd|hta|jar|iso|lnk|html?|zip|rar|7z)$~i', $path, $ext ) ) {
			$out[] = array(
				'level' => 'medium',
				/* translators: %s: file extension. */
				'text'  => sprintf( __( 'The link points directly to a .%s file. Only open such files if you expected them from a trusted sender.', 'phishnoo-phishing-awareness' ), strtolower( $ext[1] ) ),
			);
		}

		if ( isset( $parts['scheme'] ) && 'http' === strtolower( $parts['scheme'] ) && preg_match( '~^https?://~i', $link ) ) {
			$out[] = array(
				'level' => 'low',
				/* translators: %s: host name. */
				'text'  => sprintf( __( 'The link to %s uses plain HTTP, so the connection is not encrypted.', 'phishnoo-phishing-awareness' ), $host ),
			);
		}

		if ( isset( $parts['port'] ) && ! in_array( (int) $parts['port'], array( 80, 443 ), true ) ) {
			$out[] = array(
				'level' => 'low',
				/* translators: 1: host name, 2: port number. */
				'text'  => sprintf( __( 'The link to %1$s uses an unusual port (%2$d).', 'phishnoo-phishing-awareness' ), $host, (int) $parts['port'] ),
			);
		}

		if ( strlen( $link ) > 150 ) {
			$out[] = array(
				'level' => 'low',
				__( 'The link is unusually long, which can hide the real domain or tracking details.', 'phishnoo-phishing-awareness' ),
			);
		}

		return $out;
	}

	/**
	 * Check the message text for social-engineering patterns.
	 *
	 * @param string   $input Text.
	 * @param string[] $links Links found.
	 * @return array<int, array{level: string, text: string}>
	 */
	private static function check_text( $input, $links ) {
		$out   = array();
		$lower = function_exists( 'mb_strtolower' ) ? mb_strtolower( $input ) : strtolower( $input );

		$groups = array(
			'urgency'  => array(
				'level'   => 'medium',
				'words'   => array( 'urgent', 'immediately', 'within 24 hours', 'within 48 hours', 'act now', 'final notice', 'last warning', 'expires today', 'suspended', 'will be closed', 'will be locked', 'deactivat', 'dringend', 'onmiddellijk', 'binnen 24 uur', 'geblokkeerd' ),
				'message' => __( 'The message creates time pressure or threatens that an account will be blocked. Phishing often pushes people to act before they think.', 'phishnoo-phishing-awareness' ),
			),
			'creds'    => array(
				'level'   => 'medium',
				'words'   => array( 'verify your account', 'confirm your password', 'update your payment', 'validate your account', 'login to verify', 'sign in to verify', 're-enter your password', 'one-time code', 'verification code', 'bevestig uw', 'verifieer uw', 'wachtwoord' ),
				'message' => __( 'The message asks you to verify, confirm or re-enter account or payment details. Open the service yourself instead of using the link in the message.', 'phishnoo-phishing-awareness' ),
			),
			'money'    => array(
				'level'   => 'medium',
				'words'   => array( 'gift card', 'giftcard', 'wire transfer', 'bank transfer', 'change of bank', 'new bank details', 'overdue invoice', 'crypto', 'bitcoin', 'cadeaubon', 'bankgegevens' ),
				'message' => __( 'The message mentions payments, gift cards or changed bank details. Confirm any payment request through a known phone number or channel.', 'phishnoo-phishing-awareness' ),
			),
			'attach'   => array(
				'level'   => 'low',
				'words'   => array( 'enable macros', 'enable content', 'enable editing', 'voicemail', 'shared a document', 'secure message', 'view document', 'download attachment' ),
				'message' => __( 'The message refers to an attachment, a shared document or enabling macros or content. Unexpected attachments are a common way to deliver malware.', 'phishnoo-phishing-awareness' ),
			),
			'greeting' => array(
				'level'   => 'low',
				'words'   => array( 'dear customer', 'dear user', 'dear account holder', 'valued customer', 'geachte klant' ),
				'message' => __( 'The message uses a generic greeting instead of your name, which can indicate a mass mailing.', 'phishnoo-phishing-awareness' ),
			),
			'secrecy'  => array(
				'level'   => 'low',
				'words'   => array( 'keep this confidential', 'do not tell', 'between us', 'are you at your desk', 'quick favour', 'quick favor' ),
				'message' => __( 'The message asks for secrecy or a quick favour, a pattern often seen in CEO fraud.', 'phishnoo-phishing-awareness' ),
			),
		);

		foreach ( $groups as $group ) {
			foreach ( $group['words'] as $word ) {
				if ( false !== strpos( $lower, $word ) ) {
					$out[] = array(
						'level' => $group['level'],
						'text'  => $group['message'],
					);
					break;
				}
			}
		}

		// Display text that shows one domain while the link goes elsewhere (HTML or Markdown).
		if ( preg_match_all( '~<a\s[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>~is', $input, $anchors, PREG_SET_ORDER ) ) {
			foreach ( $anchors as $a ) {
				$shown = self::extract_links( wp_strip_all_tags( $a[2] ) );
				if ( self::mismatch( $a[1], $shown ) ) {
					$out[] = array(
						'level' => 'high',
						/* translators: 1: domain shown to the reader, 2: domain the link really opens. */
						'text'  => sprintf( __( 'The visible link text shows %1$s, but the link actually opens %2$s.', 'phishnoo-phishing-awareness' ), self::host_of( $shown[0] ), self::host_of( $a[1] ) ),
					);
				}
			}
		}
		if ( preg_match_all( '~\[([^\]]+)\]\(([^)\s]+)\)~', $input, $md, PREG_SET_ORDER ) ) {
			foreach ( $md as $a ) {
				$shown = self::extract_links( $a[1] );
				if ( self::mismatch( $a[2], $shown ) ) {
					$out[] = array(
						'level' => 'high',
						/* translators: 1: domain shown to the reader, 2: domain the link really opens. */
						'text'  => sprintf( __( 'The visible link text shows %1$s, but the link actually opens %2$s.', 'phishnoo-phishing-awareness' ), self::host_of( $shown[0] ), self::host_of( $a[2] ) ),
					);
				}
			}
		}

		if ( ! empty( $links ) && preg_match( '/\b(click|tap|klik|open)\b.{0,40}\b(here|link|button|hier)\b/iu', $input ) ) {
			$out[] = array(
				'level' => 'low',
				__( 'The message urges you to click a link or button. Hover over links to see where they really go, or type the address yourself.', 'phishnoo-phishing-awareness' ),
			);
		}

		return $out;
	}

	/**
	 * Whether the shown link text names a different domain than the target.
	 *
	 * @param string   $href  Link target.
	 * @param string[] $shown Links found in the visible text.
	 * @return bool
	 */
	private static function mismatch( $href, $shown ) {
		if ( empty( $shown ) ) {
			return false;
		}
		$target_host = self::base_domain( self::host_of( $href ) );
		$shown_host  = self::base_domain( self::host_of( $shown[0] ) );
		return '' !== $target_host && '' !== $shown_host && $target_host !== $shown_host;
	}

	/**
	 * Host of a link.
	 *
	 * @param string $link Link.
	 * @return string
	 */
	private static function host_of( $link ) {
		$link = trim( $link );
		if ( ! preg_match( '~^[a-z][a-z0-9+.-]*://~i', $link ) ) {
			$link = 'http://' . $link;
		}
		$host = wp_parse_url( $link, PHP_URL_HOST );
		return is_string( $host ) ? strtolower( $host ) : '';
	}

	/**
	 * Last two labels of a host, a rough registrable domain.
	 *
	 * @param string $host Host.
	 * @return string
	 */
	private static function base_domain( $host ) {
		$labels = explode( '.', $host );
		return implode( '.', array_slice( $labels, -2 ) );
	}
}
