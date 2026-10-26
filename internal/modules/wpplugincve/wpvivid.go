package wpplugincve

import (
	"context"
	"fmt"
	"net/url"
	"time"
)

// ---- 10. WPvivid Backup & Migration -- send_to_site_connect reachability ----
//
// Covers three distinct CVEs that all live behind the SAME code entry
// point (class-wpvivid-send-to-site.php's WPvivid_Send_to_site, hooked
// on WordPress' own 'plugins_loaded' action -- reachable via a plain
// POST to ANY URL on the site, not just admin-ajax.php):
//
//   - CVE-2026-1357 (Unauthenticated Arbitrary File Upload, < 0.9.124)
//   - CVE-2026-19725 (Unauthenticated Path Traversal via
//     send_to_site_connect, < 0.9.131)
//   - CVE-2024-10962 (Unauthenticated PHP Object Injection via
//     replace_row_data/replace_serialize_data, < 0.9.108)
//
// Deep-dived into the plugin's OWN shipped source (wordpress.org,
// versions 0.9.107/0.9.123/0.9.130) and its bundled phpseclib crypto
// library for all three, specifically to find a safe way to go further
// than reachability -- and specifically did NOT stop at "looks hard,
// give up quickly": class-wpvivid-crypt.php's decrypt_message() feeds
// an RSA-decrypt failure's return value (phpseclib's Crypt_RSA::decrypt
// cleanly returns bool(false) on any invalid/wrong-key ciphertext)
// directly into Crypt_Rijndael::setKey() with no validation at all --
// a real, exploitable "improper error handling" class of crypto bug
// (this is what the public CVE-2026-1357 disclosures describe in that
// exact phrase) that would let an attacker who never has the site's
// real private key still control the resulting AES key and therefore
// the decrypted JSON (backup_id, file paths, serialized data) that
// CVE-2026-19725/CVE-2024-10962 need attacker control over.
//
// This was NOT implemented as a full exploit anyway, for one concrete
// reason: correctly replicating phpseclib's exact Rijndael wire format
// (CBC by default, IV handling when none is ever explicitly set,
// internal padding behavior) byte-for-byte, with no real vulnerable
// WordPress+WPvivid install available in this environment to validate
// the construction against, is exactly the kind of "confident but
// unverified" crypto code this project's own false-positives-by-design
// rule exists to prevent -- getting one byte of IV/mode/padding wrong
// would silently fail against a REAL vulnerable target (a false
// negative no one would ever notice) while still risking a confidently
// wrong "Exploited=true" claim if some other coincidental signature
// happened to look right. Per this project's own established standard
// (nextcachepoison, tildeenum, SSRF's own escalation limit, ...): never
// ship an exploitation step that can't be verified against something
// real. A future session with a real local WordPress+WPvivid lab to
// validate the exact crypto bytes against could safely complete this.
//
// What ANY version of bbtool CAN safely, honestly confirm right now:
// this exact handler is live. Every one of these sibling functions
// (send_to_site_connect, send_to_site_finish, send_to_site_file_status,
// clear_backup_cache, ...) shares the identical shape: if
// $_POST['wpvivid_content'] isn't set, the function falls straight
// through to a bare die() with ZERO output -- while an unrecognized
// wpvivid_action value isn't intercepted at all, and WordPress serves
// its normal page. Posting wpvivid_action=send_to_site_connect alone
// (no other field) is enough to trigger that immediate, zero-byte
// termination; comparing it against a bogus action name's normal,
// full-page response is a safe, decisive, zero-guesswork differential
// proving this exact vulnerable code path is live and unauthenticated-
// reachable, without sending or guessing at any cryptographic material
// at all.
const wpvividSendToSiteAction = "send_to_site_connect"

func exploitWPvividSendToSiteReachability(ctx context.Context, siteRoot string) (Finding, bool) {
	client := httpClient(ctx, 15*time.Second)

	realStatus, realBody, rawReq, err := doPostForm(ctx, client, siteRoot, url.Values{"wpvivid_action": {wpvividSendToSiteAction}})
	if err != nil {
		return Finding{}, false
	}

	bogusAction := "bbtool_nonexistent_" + randomHex(8)
	bogusStatus, bogusBody, _, err := doPostForm(ctx, client, siteRoot, url.Values{"wpvivid_action": {bogusAction}})
	if err != nil {
		return Finding{}, false
	}

	// The real action's own signature: an abrupt, zero-byte
	// termination (die() with nothing echoed) -- while the bogus
	// action falls through to WordPress' own normal page rendering,
	// which is never empty for a real site's homepage.
	if len(realBody) != 0 || len(bogusBody) == 0 || realStatus != bogusStatus {
		return Finding{}, false
	}

	return Finding{
		Title:              "WPvivid Backup & Migration -- send_to_site_connect handler reachable (CVE-2026-1357 / CVE-2026-19725 / CVE-2024-10962)",
		Severity:           SeverityHigh,
		Exploited:          false,
		ConfirmabilityTier: TierExploitablePrimitive,
		Description: fmt.Sprintf(
			"WPvivid's inter-site-transfer handler (hooked on WordPress' own 'plugins_loaded' action, reachable by "+
				"posting wpvivid_action=%s to ANY URL on this site, not just admin-ajax.php) is live: this exact "+
				"request produced an immediate, zero-byte response (the handler's own bare die() with nothing "+
				"echoed), while an unrecognized action name fell through to %s's normal %d-byte page -- proving "+
				"WPvivid's own code, not a generic fallback, answers this unauthenticated request. wpscan already "+
				"matched this install's version against one or more CVEs that live behind this SAME handler: "+
				"CVE-2026-1357 (arbitrary file upload via an improperly-handled RSA decryption failure that lets an "+
				"attacker control the resulting AES key without ever having the site's real private key), "+
				"CVE-2026-19725 (path traversal via the backup_id value that same decrypted payload carries), and "+
				"CVE-2024-10962 (PHP Object Injection via replace_row_data/replace_serialize_data, reachable once a "+
				"staging site has been created). bbtool stops at reachability: safely replicating the exact "+
				"cryptographic wire format needed to control the decrypted payload requires byte-for-byte matching "+
				"a legacy crypto library's own CBC/IV/padding behavior, which this project only ever ships after "+
				"validating against a real vulnerable instance -- not yet done for this one.",
			wpvividSendToSiteAction, siteRoot, len(bogusBody)),
		Evidence:   fmt.Sprintf("wpvivid_action=%s: HTTP %d, 0 byte body (immediate die()). wpvivid_action=%s: HTTP %d, %d byte body (normal page).", wpvividSendToSiteAction, realStatus, bogusAction, bogusStatus, len(bogusBody)),
		URL:        siteRoot,
		RawRequest: rawReq,
	}, true
}
