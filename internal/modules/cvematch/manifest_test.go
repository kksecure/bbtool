package cvematch

import "testing"

func findFingerprint(fps []Fingerprint, product string) (Fingerprint, bool) {
	for _, fp := range fps {
		if fp.Product == product {
			return fp, true
		}
	}
	return Fingerprint{}, false
}

func TestExtractFingerprintsFromPackageJSON_RealWorldShape(t *testing.T) {
	body := `{
		"name": "example-app",
		"version": "1.0.0",
		"engines": { "node": ">=14.15.4 <15.0.0" },
		"dependencies": {
			"express": "4.17.1",
			"lodash": "^4.17.15",
			"some-workspace-pkg": "workspace:*",
			"latest-tag": "latest"
		},
		"devDependencies": {
			"jest": "~26.6.3"
		}
	}`
	fps := ExtractFingerprintsFromPackageJSON(body)

	node, ok := findFingerprint(fps, "Node.js")
	if !ok {
		t.Fatal("expected a Node.js fingerprint from engines.node")
	}
	if node.Version != "14.15.4" {
		t.Errorf("Node.js version = %q, want 14.15.4 (the first concrete version in the range)", node.Version)
	}

	express, ok := findFingerprint(fps, "express")
	if !ok || express.Version != "4.17.1" {
		t.Errorf("expected express@4.17.1, got %+v (ok=%v)", express, ok)
	}

	lodash, ok := findFingerprint(fps, "lodash")
	if !ok || lodash.Version != "4.17.15" {
		t.Errorf("expected lodash@4.17.15 (stripped of the ^ range operator), got %+v (ok=%v)", lodash, ok)
	}

	jest, ok := findFingerprint(fps, "jest")
	if !ok || jest.Version != "26.6.3" {
		t.Errorf("expected devDependencies to be included (jest@26.6.3), got %+v (ok=%v)", jest, ok)
	}

	if _, ok := findFingerprint(fps, "some-workspace-pkg"); ok {
		t.Error("expected a workspace:* reference to be skipped (no real version to correlate)")
	}
	if _, ok := findFingerprint(fps, "latest-tag"); ok {
		t.Error("expected a \"latest\" version tag to be skipped (no real version to correlate)")
	}
}

func TestExtractFingerprintsFromPackageJSON_MalformedJSONYieldsNothing(t *testing.T) {
	if fps := ExtractFingerprintsFromPackageJSON("not valid json {{{"); fps != nil {
		t.Errorf("expected nil for malformed JSON, got %+v", fps)
	}
}

func TestExtractFingerprintsFromPackageLock_V1Shape(t *testing.T) {
	body := `{
		"name": "example-app",
		"lockfileVersion": 1,
		"dependencies": {
			"express": { "version": "4.17.1" },
			"lodash": { "version": "4.17.15" }
		}
	}`
	fps := ExtractFingerprintsFromPackageLock(body)
	express, ok := findFingerprint(fps, "express")
	if !ok || express.Version != "4.17.1" {
		t.Errorf("expected express@4.17.1, got %+v (ok=%v)", express, ok)
	}
	lodash, ok := findFingerprint(fps, "lodash")
	if !ok || lodash.Version != "4.17.15" {
		t.Errorf("expected lodash@4.17.15, got %+v (ok=%v)", lodash, ok)
	}
}

func TestExtractFingerprintsFromPackageLock_V2PlusShape(t *testing.T) {
	body := `{
		"name": "example-app",
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "example-app", "version": "1.0.0" },
			"node_modules/express": { "version": "4.17.1" },
			"node_modules/lodash": { "version": "4.17.15" },
			"node_modules/some-tool/node_modules/rimraf": { "version": "3.0.2" }
		}
	}`
	fps := ExtractFingerprintsFromPackageLock(body)
	express, ok := findFingerprint(fps, "express")
	if !ok || express.Version != "4.17.1" {
		t.Errorf("expected express@4.17.1, got %+v (ok=%v)", express, ok)
	}
	// A nested/deduped dependency's package name is the real "rimraf",
	// not the full node_modules tree path it lives at.
	rimraf, ok := findFingerprint(fps, "rimraf")
	if !ok || rimraf.Version != "3.0.2" {
		t.Errorf("expected a bare rimraf@3.0.2 (path prefix stripped), got %+v (ok=%v); full list: %+v", rimraf, ok, fps)
	}
	if len(fps) != 3 {
		t.Errorf("expected exactly 3 fingerprints (root package entry excluded), got %d: %+v", len(fps), fps)
	}
}

func TestExtractFingerprintsFromPackageLock_MalformedJSONYieldsNothing(t *testing.T) {
	if fps := ExtractFingerprintsFromPackageLock("not valid json {{{"); fps != nil {
		t.Errorf("expected nil for malformed JSON, got %+v", fps)
	}
}
