package wpplugincve

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ---- 8. GiveWP unauthenticated PHP Object Injection (CVE-2024-8353, same root cause as CVE-2024-5932) ----
//
// Signature/reachability only -- deliberately NOT a full exploit
// attempt, the exact same restraint internal/modules/deserialization's
// own ProbeJBossInvoker already holds itself to for a structurally
// identical reason. Verified directly against GiveWP's own shipped
// source (downloaded from wordpress.org, version 3.14.1,
// includes/process-donation.php):
//
//   - The donation-submission AJAX action (admin-ajax.php,
//     action=give_process_donation) is registered on BOTH
//     wp_ajax_give_process_donation and
//     wp_ajax_nopriv_give_process_donation -- reachable unauthenticated,
//     confirming the attack surface itself needs no session.
//   - The vulnerable give_title field IS read with no type/format
//     validation (give_process_donation_form's own
//     give_get_donation_form_user() does
//     strip_tags(trim($post_data['give_title'])) and nothing else --
//     strip_tags never touches PHP's own serialization syntax).
//   - BUT the actual unserialize() call this CVE depends on does NOT
//     happen in this same request: give_title is first stored as donor
//     meta (_give_donor_title_prefix), and only gets run through
//     unserialize() later, through WordPress' own standard meta API
//     (which auto-unserializes every value it reads back) -- on a
//     SEPARATE, later read bbtool has no unauthenticated way to force
//     in the same request (an admin viewing the donor list, a receipt
//     render, ...). Completing a full donation to reach that later
//     read would also mean writing a real, persistent donor/donation
//     record into the target's live database -- exactly the kind of
//     non-reversible side effect this catalog's own doc comment rules
//     out automating, the same reasoning Duplicator's own entry
//     already applies to not submitting its install form.
//
// What this DOES confirm, safely and unconditionally: the exact
// AJAX action the public disclosure targets is live and reachable by
// an anonymous request, and GiveWP's own validation code (not a
// generic "invalid ajax action" WordPress stub) is what answers it --
// proven by comparing its response against a deliberately-bogus,
// never-registered action name. Combined with wpscan's own version
// match (the only way this entry ever runs at all), this is reported
// as an honest exploitable-primitive, never Exploited=true.
const givewpAjaxAction = "give_process_donation"

func givewpAjaxURL(siteRoot string) string {
	return siteRoot + "/wp-admin/admin-ajax.php"
}

func probeGiveWPReachability(ctx context.Context, siteRoot string) (Finding, bool) {
	client := httpClient(ctx, 15*time.Second)
	ajaxURL := givewpAjaxURL(siteRoot)

	// The real action, with no other fields -- GiveWP's own nonce
	// check (give_verify_donation_form_nonce) fails immediately on
	// missing give-form-hash/give-form-id, but that failure path is
	// GiveWP's OWN code (give_ajax_donation_errors + give_die()), not
	// WordPress' generic unregistered-action stub -- which is exactly
	// the distinction this check needs: does this exact action exist
	// and run plugin code at all.
	realStatus, realBody, rawReq, err := doPostForm(ctx, client, ajaxURL, url.Values{"action": {givewpAjaxAction}, "give_ajax": {"true"}})
	if err != nil {
		return Finding{}, false
	}

	// Control: an action name that (barring an astronomically
	// unlikely collision) nothing on this site ever registers --
	// WordPress' own admin-ajax.php dispatcher answers an unregistered
	// action with a fixed, generic "0" body regardless of what plugins
	// are installed. If the real action's response is identical to
	// this control's, the action isn't actually registered here (a
	// different/patched version, or the action was renamed/removed),
	// and this check has nothing to report.
	bogusAction := "bbtool_nonexistent_" + randomHex(8)
	bogusStatus, bogusBody, _, err := doPostForm(ctx, client, ajaxURL, url.Values{"action": {bogusAction}, "give_ajax": {"true"}})
	if err != nil {
		return Finding{}, false
	}

	if realStatus == bogusStatus && strings.TrimSpace(realBody) == strings.TrimSpace(bogusBody) {
		return Finding{}, false // this exact action isn't live here
	}

	return Finding{
		Title:              "GiveWP unauthenticated PHP Object Injection -- donation endpoint reachable (CVE-2024-8353)",
		Severity:           SeverityHigh,
		Exploited:          false,
		ConfirmabilityTier: TierExploitablePrimitive,
		Description: fmt.Sprintf(
			"GiveWP's donation-processing AJAX action (%s, action=%s) is live and reachable by a completely "+
				"anonymous request -- its response is distinct from a deliberately-bogus, never-registered action "+
				"name sent the same way, proving GiveWP's own code (not a generic 'unknown action' stub) answers it. "+
				"wpscan already matched this install's version against CVE-2024-8353/CVE-2024-5932: the give_title "+
				"field this endpoint accepts is stored with no type/format validation and later unserialize()'d via "+
				"WordPress' own standard meta API whenever it's read back (a donor list, a receipt), which is what "+
				"a disclosed POP chain turns into arbitrary file deletion and remote code execution. bbtool stops at "+
				"reachability: actually triggering the vulnerable unserialize() call would require completing a real "+
				"donation (a persistent, non-reversible database write this project never automates) and then "+
				"reading it back through a session bbtool doesn't have -- see internal/modules/deserialization's own "+
				"ProbeJBossInvoker for the identical restraint applied to a structurally identical problem.",
			ajaxURL, givewpAjaxAction),
		Evidence:   fmt.Sprintf("action=%s: HTTP %d, %d byte body -- distinct from bogus action=%s: HTTP %d, %d byte body", givewpAjaxAction, realStatus, len(realBody), bogusAction, bogusStatus, len(bogusBody)),
		URL:        ajaxURL,
		RawRequest: rawReq,
	}, true
}

// exploitGiveWPPOI is the catalog-facing entry point -- named per this
// catalog's own convention (exploitXxx) even though it deliberately
// never confirms exploitation, only reachability; see this file's own
// doc comment for why.
func exploitGiveWPPOI(ctx context.Context, siteRoot string) (Finding, bool) {
	return probeGiveWPReachability(ctx, siteRoot)
}
