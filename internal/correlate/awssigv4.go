package correlate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// signAWSGetCallerIdentity builds a fully-formed, SigV4-signed
// Authorization header value for STS's GetCallerIdentity action --
// exactly one read-only, well-documented, stable API call ("who does
// this access key belong to"), never any data-touching AWS API. No AWS
// SDK dependency is pulled in for this: SigV4 is a small, fixed,
// publicly-documented algorithm (four HMAC-SHA256 derivations plus one
// canonical-request hash), and adding a full SDK for one endpoint would
// be a heavy dependency for a single read-only check.
//
// A signing bug here can only ever produce a false NEGATIVE, never a
// false positive: AWS itself is the one deciding pass/fail on the
// other end of this request, and it always responds with one of two
// unambiguous, well-documented shapes -- a genuine
// <GetCallerIdentityResponse> on success, or a <ErrorResponse> (e.g.
// InvalidClientTokenId, SignatureDoesNotMatch) on any credential or
// signing problem. There is no ambiguous middle ground for this
// specific check to misinterpret as a success, unlike a same-site
// login-form/API-key reuse attempt (see reactions.go), which is why
// this one path doesn't need the reproduce-twice/baseline-diff
// discipline the rest of this package applies.
func signAWSGetCallerIdentity(accessKeyID, secretKey, amzDate string) (authorization string) {
	const (
		region  = "us-east-1" // STS's global endpoint accepts (and expects) this signing region regardless of the key's real home region
		service = "sts"
		host    = "sts.amazonaws.com"
		payload = "Action=GetCallerIdentity&Version=2011-06-15"
	)
	dateStamp := amzDate[:8]

	canonicalHeaders := "content-type:application/x-www-form-urlencoded\n" +
		"host:" + host + "\n" +
		"x-amz-date:" + amzDate + "\n"
	signedHeaders := "content-type;host;x-amz-date"

	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256Hex(payload)

	credentialScope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + credentialScope + "\n" + sha256Hex(canonicalRequest)

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	return "AWS4-HMAC-SHA256 Credential=" + accessKeyID + "/" + credentialScope +
		", SignedHeaders=" + signedHeaders + ", Signature=" + signature
}

// awsAmzDate returns the current time formatted the way SigV4 requires
// for its x-amz-date header/signing input (e.g. "20060102T150405Z").
func awsAmzDate() string {
	return time.Now().UTC().Format("20060102T150405Z")
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
