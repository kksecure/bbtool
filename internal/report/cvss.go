package report

import (
	"fmt"
	"math"
	"strings"
)

// BaseScore computes the CVSS v3.0/v3.1 base score for a vector string
// such as "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H". The base
// metric formula is identical between v3.0 and v3.1, so one
// implementation covers both. Returns an error if the vector is
// malformed or missing a required metric.
func BaseScore(vector string) (float64, error) {
	metrics, err := parseCVSSVector(vector)
	if err != nil {
		return 0, err
	}

	av, ok := avWeights[metrics["AV"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid AV metric")
	}
	ac, ok := acWeights[metrics["AC"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid AC metric")
	}
	ui, ok := uiWeights[metrics["UI"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid UI metric")
	}
	scope := metrics["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("cvss: missing/invalid S metric")
	}
	prTable := prWeightsUnchanged
	if scope == "C" {
		prTable = prWeightsChanged
	}
	pr, ok := prTable[metrics["PR"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid PR metric")
	}
	c, ok := ciaWeights[metrics["C"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid C metric")
	}
	i, ok := ciaWeights[metrics["I"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid I metric")
	}
	a, ok := ciaWeights[metrics["A"]]
	if !ok {
		return 0, fmt.Errorf("cvss: missing/invalid A metric")
	}

	iscBase := 1 - ((1 - c) * (1 - i) * (1 - a))
	exploitability := 8.22 * av * ac * pr * ui

	if iscBase <= 0 {
		return 0, nil
	}

	var isc, base float64
	if scope == "U" {
		isc = 6.42 * iscBase
		base = math.Min(isc+exploitability, 10)
	} else {
		isc = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
		base = math.Min(1.08*(isc+exploitability), 10)
	}
	return roundUpToTenth(base), nil
}

// Severity maps a CVSS v3 base score to its qualitative rating per
// the FIRST CVSS v3 spec ranges.
func SeverityForScore(score float64) string {
	switch {
	case score == 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

func roundUpToTenth(v float64) float64 {
	return math.Ceil(v*10) / 10
}

func parseCVSSVector(vector string) (map[string]string, error) {
	metrics := map[string]string{}
	parts := strings.Split(strings.TrimSpace(vector), "/")
	for _, p := range parts {
		if p == "" || strings.HasPrefix(p, "CVSS:") {
			continue
		}
		kv := strings.SplitN(p, ":", 2)
		if len(kv) != 2 {
			continue
		}
		metrics[kv[0]] = kv[1]
	}
	if len(metrics) == 0 {
		return nil, fmt.Errorf("cvss: empty or malformed vector %q", vector)
	}
	return metrics, nil
}

var avWeights = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
var acWeights = map[string]float64{"L": 0.77, "H": 0.44}
var uiWeights = map[string]float64{"N": 0.85, "R": 0.62}
var ciaWeights = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
var prWeightsUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
var prWeightsChanged = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
