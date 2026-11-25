package bizlogic

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"bbtool/internal/htmlform"
)

// This file holds the aggressive-only ("prove the server actually
// ACCEPTS the tampered total") follow-up to TestNumericTampering's
// reflected-at-review result. Everything here runs ONLY when
// TestNumericTampering is called with aggressive==true (which scan.go
// wires to scope.EnableAggressiveExploit); with aggressive==false the
// tamper loop behaves exactly as it always did -- a reflected-at-review
// value is a Medium, Exploited:false finding and nothing here is ever
// reached.
//
// WHY a separate, gated path at all: a tampered price/quantity merely
// being echoed back at a "review your order" step is NOT proof the
// backend accepted it -- intermediate review pages routinely reflect
// whatever the user typed before any real server-side validation later
// in the flow (that's exactly why TestNumericTampering keeps that case
// at Exploited:false). The only way to turn "reflected at review" into
// genuine proof is to actually reach an order-created/success state
// carrying the tampered total -- but doing that blindly would risk
// completing a real, paid transaction, so this is allowed ONLY in the
// two cases that provably do NOT move real money:
//
//   - the tampered resulting total is <= 0 (a free/negative order --
//     no money changes hands no matter what), or
//   - the order record is created in a pending/unpaid/created state
//     BEFORE any real payment/card step (we detect an order-
//     confirmation state WITHOUT ever submitting payment-card data,
//     and only when no real payment-gateway step sits between review
//     and completion).
//
// A flow whose non-zero total would reach a real payment gateway step
// is NEVER auto-completed -- it keeps the existing reflected-at-review
// Exploited:false finding instead. We also never submit real payment
// details and never touch email/notification endpoints.

const (
	// maxCompletionAttempts bounds how many real order-completion
	// submissions a single TestNumericTampering call will make -- each
	// one is a genuine (albeit free/unpaid) state-changing write, so it
	// is kept small, and we stop entirely after the first success.
	maxCompletionAttempts = 3
)

// paymentCardFieldRe matches an input NAME/id/placeholder that carries
// real payment-card data -- the presence of any such field in the form
// we would have to submit means completing the flow requires real card
// details, which we never provide: the attempt is aborted and the
// reflected-at-review Exploited:false finding is kept instead.
var paymentCardFieldRe = regexp.MustCompile(`(?i)card.?number|cardnum|\bccnum\b|cc.?number|\bcvv\b|\bcvc\b|card.?code|security.?code|exp(?:iry|iration)|\bcardholder\b|credit.?card|debit.?card|\biban\b`)

// paymentGatewayMarkerRe matches response CONTENT that indicates a real
// payment-gateway / card-entry step sits between the review step and
// order completion. If this is present and the tampered total is > 0,
// completing the flow would charge real money, so it is never done.
var paymentGatewayMarkerRe = regexp.MustCompile(`(?i)card number|cvv|cvc|expiry date|expiration date|cardholder|credit card|debit card|\bstripe\b|\bpaypal\b|braintree|\badyen\b|checkout\.com|enter your (?:card|payment)|payment details|pay with card|billing information`)

// emailNotificationActionRe matches a form action that is an email/
// notification/subscribe endpoint rather than an order-completion one --
// a HARD constraint is to skip these entirely.
var emailNotificationActionRe = regexp.MustCompile(`(?i)email|notify|notification|subscribe|newsletter|/sms|contact-?us|feedback`)

// confirmOrderContextRe matches the submit-button text or action path of
// a follow-up form that COMPLETES/places the order (as opposed to the
// original tampering form re-rendered on the review page).
var confirmOrderContextRe = regexp.MustCompile(`(?i)place\s*order|complete\s*order|confirm\s*order|submit\s*order|complete\s*purchase|place\s*your\s*order|finish\s*order|/place-?order|/complete-?order|/confirm-?order|/submit-?order|/order/confirm|/checkout/complete`)

// orderConfirmationMarkerRe matches response content proving a real
// order record was created/confirmed -- an order id / confirmation
// number, or explicit order-placed/created wording. Required (together
// with the tampered total being present) before Exploited:true.
var orderConfirmationMarkerRe = regexp.MustCompile(`(?i)order\s*(?:id|number|no\.?|#|reference|confirmed|placed|created|received|complete)|confirmation\s*(?:number|code|id|#)|thank you for your order|your order (?:has been|is|was) (?:placed|confirmed|received|created)|order\s*#?\s*\d+|receipt\s*(?:id|number|#)`)

// pendingStateMarkerRe matches content showing the created order is in a
// pending/unpaid/created (pre-payment) state -- required for the
// non-free "order created before payment" branch, so a claim is only
// made when no real payment has actually occurred.
var pendingStateMarkerRe = regexp.MustCompile(`(?i)\bpending\b|\bunpaid\b|awaiting payment|not yet paid|payment pending|order created|"?status"?\s*[:=]\s*"?(?:created|pending|unpaid|new|awaiting)`)

// paidStateMarkerRe matches content showing real money actually moved --
// if this appears for a non-zero total, we must NOT claim Exploited
// (and in practice we gate before ever submitting such a flow).
var paidStateMarkerRe = regexp.MustCompile(`(?i)payment (?:successful|received|complete|completed|confirmed|processed)|successfully charged|\bcharged\b|paid in full|transaction (?:successful|approved|completed)|card (?:charged|debited)`)

// isPaymentCardField reports whether in is a real payment-card field.
func isPaymentCardField(in htmlform.Input) bool {
	return paymentCardFieldRe.MatchString(in.Name + " " + in.ID + " " + in.Placeholder)
}

// formHasPaymentCardField reports whether form contains any payment-card
// field -- completing such a form would require real card data.
func formHasPaymentCardField(form htmlform.Form) bool {
	for _, in := range form.Inputs {
		if isPaymentCardField(in) {
			return true
		}
	}
	return false
}

// findCompleteOrderForm returns the first form parsed from reviewBody
// that completes/places the order -- recognized from its own submit-
// button text or its action path matching confirmOrderContextRe, never
// from any one site's exact wording.
func findCompleteOrderForm(reviewBody string) (htmlform.Form, bool) {
	for _, form := range htmlform.Parse(reviewBody) {
		if confirmOrderContextRe.MatchString(form.Action) {
			return form, true
		}
		for _, in := range form.InputsOfType("submit") {
			if confirmOrderContextRe.MatchString(in.Value) {
				return form, true
			}
		}
	}
	return htmlform.Form{}, false
}

// attemptCheckoutCompletion is the aggressive-only follow-up to a
// reflected-at-review numeric-tampering result. It tries to COMPLETE the
// checkout, but ONLY when doing so provably does not move real money,
// and returns an Exploited:true Finding ONLY on a genuine order-created/
// success response carrying the tampered total. In every other case it
// returns ok=false, and the caller keeps the existing reflected-at-
// review Exploited:false finding untouched.
//
// reviewURL is the URL the tampering form was submitted to (the page the
// follow-up complete-order form was returned from); reviewBody is that
// response's body; field/tv are the tampered field name and value.
func attemptCheckoutCompletion(ctx context.Context, client *http.Client, reviewURL, reviewBody, method, field, tv string, onAttempt func(string)) (*Finding, bool) {
	completeForm, ok := findCompleteOrderForm(reviewBody)
	if !ok {
		// No follow-up order-completion step in the review response -- we
		// can't complete anything, so nothing to prove here.
		return nil, false
	}

	completeURL, err := completeForm.ResolveAction(reviewURL)
	if err != nil || completeURL == "" {
		return nil, false
	}

	// HARD constraint: never submit real payment details. If the form we
	// would have to submit carries any payment-card field, completing it
	// means providing card data -- abort and keep the Exploited:false
	// finding.
	if formHasPaymentCardField(completeForm) {
		if onAttempt != nil {
			onAttempt("skipping checkout completion: the order-completion form requires payment-card data -- never submitted")
		}
		return nil, false
	}
	// HARD constraint: skip email/notification endpoints entirely.
	if emailNotificationActionRe.MatchString(completeURL) {
		if onAttempt != nil {
			onAttempt("skipping checkout completion: order-completion action looks like an email/notification endpoint -- skipped")
		}
		return nil, false
	}

	// Decide whether completing this flow is SAFE (provably no real money
	// moves), and whether a pending/unpaid state must be confirmed.
	tamperedTotalNonPositive := false
	if f, perr := strconv.ParseFloat(strings.TrimSpace(tv), 64); perr == nil && f <= 0 {
		tamperedTotalNonPositive = true
	}
	gatewayPresent := paymentGatewayMarkerRe.MatchString(reviewBody)

	requirePendingState := false
	switch {
	case tamperedTotalNonPositive:
		// Free/negative order -- no money changes hands regardless of the
		// flow. Safe to complete; no pending-state requirement.
	case !gatewayPresent:
		// Non-zero total, but no real payment/card step sits between the
		// review step and completion -- this is the "order record created
		// in a pending/unpaid state BEFORE any payment step" case. Safe to
		// complete, but only claim on a confirmed pending/unpaid state so
		// we KNOW no real payment occurred.
		requirePendingState = true
	default:
		// Non-zero total reaching a real payment gateway step -- completing
		// would charge real money. NEVER auto-complete; keep the existing
		// reflected-at-review Exploited:false finding.
		if onAttempt != nil {
			onAttempt("not completing checkout: non-zero tampered total would reach a real payment gateway step -- keeping reflected-at-review finding")
		}
		return nil, false
	}

	// Build the completion submission: carry every field the review
	// step's own complete-order form already holds (hidden order/total
	// state included -- this is how the tampered total is carried forward
	// without any session), synthesize plausible values for empty ones,
	// and NEVER touch a credential field or a payment-card field.
	fields := map[string]string{}
	for _, in := range completeForm.Inputs {
		if in.Type == "submit" || in.Type == "button" {
			continue
		}
		if isPaymentCardField(in) || in.IsCredentialField() {
			continue
		}
		if strings.TrimSpace(in.Value) != "" {
			fields[in.Name] = in.Value
		} else {
			fields[in.Name] = in.SyntheticValue()
		}
	}
	if name, value, ok := completeForm.SubmitFieldValue(); ok {
		fields[name] = value
	}

	completeMethod := completeForm.Method
	if strings.TrimSpace(completeMethod) == "" {
		completeMethod = method
	}

	if onAttempt != nil {
		onAttempt("attempting to COMPLETE checkout via " + completeURL + " (" + reason(tamperedTotalNonPositive) + ") to prove the tampered " + field + "=" + tv + " was actually accepted")
	}

	status, body, raw, err := submitForm(ctx, client, completeURL, completeMethod, fields)
	if err != nil {
		return nil, false
	}

	// Confirm Exploited:true ONLY on a genuine order-created/success
	// response that ALSO carries the tampered total -- never on the
	// review-step reflection alone.
	if status < 200 || status >= 400 {
		return nil, false
	}
	if rejectionWordRe.MatchString(body) {
		return nil, false
	}
	if !orderConfirmationMarkerRe.MatchString(body) {
		return nil, false
	}
	if !valueAppearsBoundToField(body, field, tv) {
		// The order was created but the tampered value isn't present in the
		// confirmation -- not proof the tampered total drove it.
		return nil, false
	}
	// Safety backstop: if the completion response shows real money was
	// actually charged for a non-zero total, do NOT claim it (we should
	// have gated before ever submitting, but never report a real paid
	// order either way).
	if !tamperedTotalNonPositive && paidStateMarkerRe.MatchString(body) {
		return nil, false
	}
	if requirePendingState && !pendingStateMarkerRe.MatchString(body) {
		// Couldn't confirm the order is in a pre-payment pending/unpaid
		// state, so we can't be sure no real payment occurred -- stay
		// conservative and keep the Exploited:false finding.
		return nil, false
	}

	if onAttempt != nil {
		onAttempt("checkout COMPLETED at " + completeURL + " with tampered " + field + "=" + tv + " present in a confirmed order response -- Exploited")
	}

	stateNote := "a free/negative total (<= 0), so no real payment could occur"
	if requirePendingState {
		stateNote = "a pending/unpaid order created before any payment step (no payment-card data was submitted, and no real payment-gateway step was present)"
	}

	return &Finding{
		Title:    "Tampered numeric value accepted into a completed order: " + field,
		Severity: SeverityMedium,
		// Exploited:true is justified here (unlike the reflected-at-review
		// case) because the checkout was actually driven to an order-
		// created/confirmed response that carries the tampered value --
		// concrete proof the server accepted it into a real order, reached
		// only in a case that provably moves no real money.
		Exploited: true,
		Description: "Submitting " + field + "=" + tv + " to " + reviewURL + " was reflected at the review step, and the checkout was then " +
			"completed at " + completeURL + " (status " + strconv.Itoa(status) + "): the server returned an order-confirmation response that " +
			"carries the tampered " + field + " value -- concrete proof the backend ACCEPTED the tampered value into a real order, not merely " +
			"echoed it at a review step. This was completed only because it is " + stateNote + "; no real payment details were ever submitted. " +
			"Verify the resulting order state manually.",
		Evidence:   field + "=" + tv + " present in a confirmed order response from " + completeURL,
		URL:        completeURL,
		RawRequest: raw,
	}, true
}

// reason renders a short live-log reason string for which safe branch an
// attempted completion took.
func reason(nonPositive bool) string {
	if nonPositive {
		return "free/negative total"
	}
	return "order created before any payment step"
}
